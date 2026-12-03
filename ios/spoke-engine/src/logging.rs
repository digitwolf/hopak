//! The engine's log lines, delivered to one sink: the C ABI's log callback on iOS (Swift writes them to
//! `os_log` and its log files, DESIGN.md section 11.2), standard error in the Linux harness.
//!
//! Only the engine's own lines go out. No `tracing` subscriber is installed, so GotaTun's events go nowhere:
//! several of them format peer state with `{:?}`, and GotaTun's `Peer` prints its preshared key that way.
//!
//! Lines are bounded (at most [`MAX_LINE`] bytes) and rate-limited (at most [`MAX_LINES_PER_SECOND`], then
//! one line that counts the suppressed ones), so a fault on the packet path cannot flood Swift's log ring.
//! Nothing here logs a key, a preshared key or the configuration text, and no caller passes one.
//!
//! # One logger thread
//!
//! Engine threads never call the sink. They format a line and put it in a bounded queue, which one logger
//! thread per installed sink drains, so:
//! - the sink runs on that one thread, one call at a time, and needs no locking of its own;
//! - a slow sink costs lines (counted and reported as suppressed), never time on a runtime worker that
//!   carries traffic;
//! - stopping the engine never waits for the sink while it holds something the sink might wait for.
//!
//! [`set_sink`] replaces the sink: it closes the old queue and waits up to [`DRAIN_TIMEOUT`] for the old
//! thread to deliver what is queued and return from its last call. A sink that blocks longer (for example
//! a Swift callback that waits synchronously for the queue that is stopping the engine) is abandoned: no
//! further call into it starts, but the call in progress returns whenever it returns. [`set_sink`] reports
//! which of the two happened.

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest line handed to the sink, in bytes.
pub const MAX_LINE: usize = 512;

/// At most this many lines per second reach the sink.
pub const MAX_LINES_PER_SECOND: u32 = 20;

/// How long [`set_sink`] waits for the previous sink's thread to finish.
pub const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Lines waiting for the logger thread: three seconds of lines at the rate limit. A sink that blocks
/// longer loses the lines after these.
const QUEUE: usize = 64;

/// Room in the queue beyond [`QUEUE`] that only fatal lines may use, so that the event Swift acts on is
/// never lost to a full queue. An engine raises at most one.
const FATAL_RESERVE: usize = 4;

/// A log level, with the integer values of the C ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum Level {
    /// The engine stopped carrying traffic on its own (the TUN or the UDP side failed). It is not an
    /// ordinary severity but an event: the extension should end the tunnel with `cancelTunnelWithError`.
    Fatal = 0,
    /// An operation failed.
    Error = 1,
    /// Something is wrong but the engine carries on.
    Warn = 2,
    /// Lifecycle events: start, stop, sleep, wake, network changes.
    Info = 3,
    /// Detail for debugging.
    Debug = 4,
}

impl Level {
    /// The level as the C ABI's integer.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    const fn from_i32(value: i32) -> Level {
        match value {
            0 => Level::Fatal,
            1 => Level::Error,
            2 => Level::Warn,
            3 => Level::Info,
            _ => Level::Debug,
        }
    }
}

/// Receives each line, on the logger thread only and one call at a time. It must return promptly and must
/// not call back into the engine.
pub type Sink = Box<dyn Fn(Level, &str) + Send>;

/// The logger thread of the installed sink, and what emitters and [`set_sink`] need to reach it.
struct Logger {
    lines: SyncSender<(Level, String)>,
    /// Lines in the queue, counted apart because `std`'s channel does not say.
    queued: Arc<AtomicUsize>,
    /// Held by the thread across each call into the sink; set to false when the sink is abandoned.
    open: Arc<Mutex<bool>>,
    /// Set instead of `open` when the sink is abandoned during a call, which holds `open`.
    abandoned: Arc<AtomicBool>,
    /// Disconnects when the thread ends.
    done: Receiver<()>,
    thread: JoinHandle<()>,
}

impl Logger {
    /// Starts the thread for `sink`; `None` if no thread can be started, and then nothing is logged.
    fn spawn(sink: Sink) -> Option<Logger> {
        let (lines, queue) = sync_channel::<(Level, String)>(QUEUE + FATAL_RESERVE);
        let (done_tx, done) = sync_channel::<()>(1);
        let queued = Arc::new(AtomicUsize::new(0));
        let open = Arc::new(Mutex::new(true));
        let abandoned = Arc::new(AtomicBool::new(false));
        let thread = {
            let (queued, open, abandoned) = (Arc::clone(&queued), Arc::clone(&open), Arc::clone(&abandoned));
            std::thread::Builder::new()
                .name("hpk-spoke-log".into())
                .spawn(move || {
                    // Dropped when the thread ends, which disconnects `done`.
                    let _done = done_tx;
                    for (level, line) in queue {
                        queued.fetch_sub(1, Ordering::Relaxed);
                        let open = open.lock().unwrap_or_else(PoisonError::into_inner);
                        if !*open || abandoned.load(Ordering::Acquire) {
                            break;
                        }
                        sink(level, &line);
                    }
                })
                .ok()?
        };
        Some(Logger {
            lines,
            queued,
            open,
            abandoned,
            done,
            thread,
        })
    }

    /// Queues a line without waiting; false when it was dropped.
    fn offer(&self, level: Level, line: String) -> bool {
        let limit = if level == Level::Fatal {
            QUEUE + FATAL_RESERVE
        } else {
            QUEUE
        };
        if self.queued.fetch_add(1, Ordering::Relaxed) >= limit {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        if self.lines.try_send((level, line)).is_err() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Closes the queue and waits up to `timeout` for the thread to deliver what is queued; true when it
    /// finished, false when the sink was abandoned in a call that had not returned.
    fn finish(self, timeout: Duration) -> bool {
        let Logger {
            lines,
            open,
            abandoned,
            done,
            thread,
            ..
        } = self;
        drop(lines);
        match done.recv_timeout(timeout) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                // The thread has left its loop; joining only reaps it. A panic in the sink (tests only;
                // release builds abort) has nothing left to report.
                let _ = thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                // `open` is held while a call runs. Free: the thread is between two calls and starts no
                // other. Held: the call in progress returns when it returns, and the thread stops after it.
                let between_calls = match open.try_lock() {
                    Ok(mut open) => {
                        *open = false;
                        true
                    }
                    Err(_) => false,
                };
                abandoned.store(true, Ordering::Release);
                between_calls
            }
        }
    }
}

/// The installed sink's logger. Emitters hold the lock only to queue a line, never across a call into the
/// sink, which runs on the logger thread.
static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

static MAX_LEVEL: AtomicI32 = AtomicI32::new(Level::Info as i32);

/// Lines in the current one-second window, and lines dropped in it.
struct Window {
    start: Option<Instant>,
    sent: u32,
    suppressed: u32,
}

static WINDOW: Mutex<Window> = Mutex::new(Window {
    start: None,
    sent: 0,
    suppressed: 0,
});

/// Installs `sink`, or removes the sink with `None`. Returns true once the previous sink's thread has
/// delivered every queued line and returned from its last call, false when it did not within
/// [`DRAIN_TIMEOUT`] and was abandoned (see the module documentation). Never call it from inside a sink.
pub fn set_sink(sink: Option<Sink>) -> bool {
    let new = sink.and_then(Logger::spawn);
    let old = std::mem::replace(&mut *LOGGER.lock().unwrap_or_else(PoisonError::into_inner), new);
    old.is_none_or(|old| old.finish(DRAIN_TIMEOUT))
}

/// Sets the most detailed level that is delivered; [`Level::Info`] by default.
pub fn set_max_level(level: Level) {
    MAX_LEVEL.store(level.as_i32(), Ordering::Relaxed);
}

/// Whether a line at `level` would be delivered.
pub fn enabled(level: Level) -> bool {
    level <= Level::from_i32(MAX_LEVEL.load(Ordering::Relaxed))
}

/// A `fmt::Write` that keeps at most [`MAX_LINE`] bytes, cut at a character boundary.
struct Bounded(String);

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.0.len().saturating_add(c.len_utf8()) > MAX_LINE {
                return Err(fmt::Error);
            }
            // A line is one line: a newline from a cause chain or a name would split it in the sink.
            self.0.push(if c.is_control() { ' ' } else { c });
        }
        Ok(())
    }
}

/// Decides whether a line may go out now; returns the count of lines suppressed before it, to report.
fn admit(level: Level) -> Option<u32> {
    let mut window = WINDOW.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let fresh = window
        .start
        .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1));
    let mut reported = 0;
    if fresh {
        reported = window.suppressed;
        *window = Window {
            start: Some(now),
            sent: 0,
            suppressed: 0,
        };
    }
    // The fatal event always goes out: Swift acts on it.
    if window.sent >= MAX_LINES_PER_SECOND && level != Level::Fatal {
        window.suppressed = window.suppressed.saturating_add(1);
        return None;
    }
    window.sent = window.sent.saturating_add(1);
    Some(reported)
}

/// Counts a line that the queue had no room for; the next line that goes out reports it.
fn count_dropped() {
    let mut window = WINDOW.lock().unwrap_or_else(PoisonError::into_inner);
    window.suppressed = window.suppressed.saturating_add(1);
}

/// Formats one line and queues it for the sink, without waiting. Callers use the crate's `log!` macro.
pub(crate) fn emit(level: Level, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let Some(suppressed) = admit(level) else {
        return;
    };
    let mut line = Bounded(String::with_capacity(128));
    if suppressed > 0 {
        // Cannot overflow MAX_LINE: a short fixed text.
        let _ = write!(line, "({suppressed} lines suppressed) ");
    }
    // A line longer than MAX_LINE stops at the bound; what was written is kept.
    let _ = line.write_fmt(args);
    let dropped = LOGGER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(|logger| !logger.offer(level, line.0));
    if dropped {
        count_dropped();
    }
}

/// Logs one line at a level: `log!(Info, "engine started port={port}")`.
macro_rules! log {
    ($level:ident, $($arg:tt)+) => {
        $crate::logging::emit($crate::logging::Level::$level, format_args!($($arg)+))
    };
}
pub(crate) use log;

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::mpsc;
    use std::thread;

    use super::*;

    /// Serialises the tests of this crate that install a sink or log through one: there is one per process.
    pub(crate) static SINK_TESTS: Mutex<()> = Mutex::new(());

    #[test]
    fn lines_are_bounded_and_single() {
        let mut line = Bounded(String::new());
        let _ = write!(line, "a\nb{}", "\u{e9}".repeat(MAX_LINE));
        assert!(line.0.len() <= MAX_LINE);
        assert!(line.0.starts_with("a b"));
        assert!(!line.0.contains('\n'));
    }

    #[test]
    fn levels_order_from_fatal_to_debug() {
        assert!(Level::Fatal < Level::Error && Level::Info < Level::Debug);
        assert_eq!(Level::from_i32(3), Level::Info);
        assert!(enabled(Level::Fatal));
    }

    /// Regression (review of the engine): emitters called the sink themselves, under a read lock that
    /// `set_sink` needed, so a sink that waited for the thread in `set_sink` deadlocked it for good, and two
    /// runtime workers could be inside the sink at once.
    #[test]
    fn a_blocked_sink_is_abandoned_and_never_called_again() {
        let _serial = SINK_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        let (entered_tx, entered) = mpsc::channel::<String>();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let in_call = Arc::new(AtomicBool::new(false));
        let overlap = Arc::new(AtomicBool::new(false));
        let after = Arc::new(AtomicBool::new(false));
        let late = Arc::new(AtomicBool::new(false));
        {
            let (in_call, overlap, after, late) = (
                Arc::clone(&in_call),
                Arc::clone(&overlap),
                Arc::clone(&after),
                Arc::clone(&late),
            );
            set_sink(Some(Box::new(move |_, line| {
                if after.load(Ordering::SeqCst) {
                    late.store(true, Ordering::SeqCst);
                }
                if in_call.swap(true, Ordering::SeqCst) {
                    overlap.store(true, Ordering::SeqCst);
                }
                let _ = entered_tx.send(line.to_owned());
                if line == "block" {
                    // Waits, as a Swift callback might, for the thread that is about to call set_sink.
                    let _ = released.lock().unwrap().recv();
                }
                in_call.store(false, Ordering::SeqCst);
            })));
        }
        // Lines from several threads at once reach the sink one call at a time.
        let emitters: Vec<_> = (0..4)
            .map(|i| thread::spawn(move || emit(Level::Fatal, format_args!("line {i}"))))
            .collect();
        for emitter in emitters {
            emitter.join().unwrap();
        }
        for _ in 0..4 {
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        assert!(!overlap.load(Ordering::SeqCst), "two calls into the sink at once");

        emit(Level::Fatal, format_args!("block"));
        assert_eq!(entered.recv_timeout(Duration::from_secs(2)).unwrap(), "block");
        emit(Level::Fatal, format_args!("queued behind the blocked call"));
        let start = Instant::now();
        let finished = set_sink(None);
        after.store(true, Ordering::SeqCst);
        assert!(!finished, "the sink was still in a call");
        assert!(start.elapsed() < DRAIN_TIMEOUT + Duration::from_millis(500));
        release.send(()).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(
            !late.load(Ordering::SeqCst),
            "a call started after set_sink returned"
        );
        assert!(entered.try_recv().is_err(), "the queued line was delivered late");
    }

    #[test]
    fn set_sink_delivers_what_is_queued_before_it_returns() {
        let _serial = SINK_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        let got = Arc::new(Mutex::new(Vec::new()));
        {
            let got = Arc::clone(&got);
            set_sink(Some(Box::new(move |_, line| {
                thread::sleep(Duration::from_millis(5));
                got.lock().unwrap().push(line.to_owned());
            })));
        }
        for i in 0..5 {
            emit(Level::Fatal, format_args!("drained {i}"));
        }
        assert!(set_sink(None));
        let got = got.lock().unwrap();
        let drained: Vec<_> = got.iter().filter(|l| l.starts_with("drained")).collect();
        assert_eq!(drained.len(), 5, "{got:?}");
    }

    #[test]
    fn a_full_queue_drops_lines_but_keeps_room_for_the_fatal_event() {
        let logger = Logger::spawn(Box::new(|_, _| thread::sleep(Duration::from_secs(3)))).unwrap();
        // The thread takes the first line and blocks in the sink; the queue then fills.
        assert!(logger.offer(Level::Info, "first".into()));
        thread::sleep(Duration::from_millis(50));
        let accepted = (0..QUEUE + 10)
            .filter(|i| logger.offer(Level::Info, format!("info {i}")))
            .count();
        assert_eq!(accepted, QUEUE);
        assert!(logger.offer(Level::Fatal, "fatal".into()));
        assert!(!logger.finish(Duration::from_millis(10)));
    }
}
