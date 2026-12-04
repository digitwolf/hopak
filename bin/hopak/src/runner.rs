//! What the commands that create a mesh, invite, confirm, revoke, set a node's entry and join read besides
//! their arguments: the wall clock, standard input and the random source (DESIGN.md sections 3.4, 12.2 and
//! 14). The binary hands them the system's; a test or a simulation hands them its own.
//!
//! This is the seam through which `hopak admin init`, `admin invite`, `admin confirm`, `admin revoke`,
//! `admin node set` and `hopak join` run in process. Every wall-clock read of these commands goes through
//! [`Runner::clock`]: the issue time of every roster they sign, the expiry an invite is signed with, the
//! lapse an invite's wait ends at, the time a redemption is verified at and the lapse a join gives up at. The
//! authority key, the mesh id and the mesh prefix of `init`, and the seed of every invite, come from
//! [`Runner::random`]. Two draws do not: the salt and the nonce that seal the authority key in its file
//! ([`crate::authority::AdminDir::create_key`]) come from the operating system, so two runs of one seed write
//! different key files that open to the same key. The spoke commands, which take no runner, make spoke keys
//! and preshared keys from the operating system too. Every wait is a `tokio::time` sleep or time-out, after
//! which the clock is read again, so a simulation on paused time can move a lapse or a late confirmation with
//! the clock below.
//! The commands still talk over Unix sockets to an agent and a coordinator, whose own time-outs (10 s and
//! 20 s) stay true on paused time: in Tokio 1.54 the clock moves on only while the runtime has nothing to
//! run, a task that the I/O driver wakes keeps it still for that turn, and a blocking task (SQLite, a file
//! sync) holds it while it runs, so a daemon that works on a blocking thread does not see a request time
//! out. `tests/sim.rs` runs the commands that way; the other tests run them on real time with a clock of
//! their own.
//!
//! The binary takes the system's source, and nothing it reads (no configuration file, environment
//! variable or argument) can give it another: only code that builds a [`Runner`] chooses one.
//!
//! A simulated host's clock and random source, and `join` run with them:
//!
//! ```no_run
//! # async fn example() -> anyhow::Result<()> {
//! use hopak::args::{JoinArgs, Paths};
//! use hopak::runner::{Clock, Random, Runner, Scripted};
//! use hopak_proto::WallTime;
//!
//! // The wall clock of a simulated host: a start time, advanced by tokio's clock, which a test on paused
//! // time moves with `tokio::time::advance`.
//! let origin = tokio::time::Instant::now();
//! let clock = Clock::from_fn(move || {
//!     WallTime::from(1_800_000_000 + origin.elapsed().as_secs())
//! });
//! // A source that a seed gives, here a constant one; `join` draws nothing from it.
//! let random = Random::from_fn(|bytes| bytes.fill(0x5E));
//! // Standard input that is no terminal and holds the token, as `hopak join < token` would see it.
//! let mut stdin = Scripted::piped(b"hpk1.AAAA\n".to_vec());
//! let mut runner = Runner { clock, console: &mut stdin, random };
//! let paths = Paths {
//!     agent_socket: "/tmp/sim/agent.sock".into(),
//!     coord_socket: "/tmp/sim/admin.sock".into(),
//!     admin_dir: "/tmp/sim/admin".into(),
//! };
//! let args = JoinArgs { token_file: None, no_wait: false };
//! let mut out = Vec::new();
//! hopak::join::join(&paths, &args, &mut runner, &mut out).await?;
//! # Ok(())
//! # }
//! ```
//!
//! [`crate::admin::init`], [`crate::admin::revoke`], [`crate::admin::node_set`], [`crate::enrol::invite`] and
//! [`crate::enrol::confirm`] take the same runner. A test that answers the questions of `invite` and
//! `confirm` gives [`Scripted::terminal`] with the answers; one that runs them as the rigs do, without a
//! terminal, gives [`Scripted::piped`] with nothing in it. Their passphrase still comes from
//! `--passphrase-file` (`SignArgs::passphrase_file`), as in every admin test.

use std::fmt;
use std::io::{self, IsTerminal, Read};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use hopak_proto::WallTime;
use zeroize::Zeroizing;

use crate::authority;

/// The random source of the commands: the operating system's ([`Random::system`]) or a seed's
/// ([`Random::from_fn`]); the agent's own type.
pub use hopakd::Random;

/// The wall clock the commands judge lapses and expiries by.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> WallTime + Send + Sync>);

impl Clock {
    /// The system's wall clock ([`hopakd::wall_now`]).
    pub fn system() -> Self {
        Self(Arc::new(hopakd::wall_now))
    }

    /// A clock that reads `now`: a test's, or a simulation's that follows tokio's paused time.
    pub fn from_fn(now: impl Fn() -> WallTime + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    /// The time now.
    pub fn now(&self) -> WallTime {
        (self.0)()
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Clock(now {})", self.now())
    }
}

/// Standard input as the commands see it.
pub trait Console {
    /// Whether standard input is a terminal. Only then do `invite` and `confirm` ask, and only then does
    /// `join` prompt for the token.
    fn is_terminal(&self) -> bool;

    /// Whether standard output is a terminal as well. A question that only `yes` answers is put only
    /// then: with the output in a file or a pipe, the command would wait for an answer no one is asked for.
    fn can_ask(&self) -> bool;

    /// Reads standard input to its end into a buffer that wipes itself. More than `max` bytes is an error,
    /// and the buffer never grows past `max`, so no copy of a secret is left in freed memory.
    fn read_to_end(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>>;

    /// Reads one line of standard input, an answer to a question, without its line end; at most 64 bytes
    /// are kept. On a terminal, what was typed before the question is discarded first: a `yes` typed ahead
    /// must not answer a question about a fingerprint the owner has not seen yet.
    fn read_answer(&mut self) -> io::Result<String>;

    /// Reads a secret of at most `max` bytes from the terminal with echo off, after `prompt`.
    fn read_hidden(&mut self, prompt: &str, max: usize) -> anyhow::Result<Zeroizing<Vec<u8>>>;
}

/// The longest answer to a question that is kept.
const MAX_ANSWER: usize = 64;

/// Reads `reader` to its end into a buffer of `max` bytes that wipes itself: one byte past `max` is an
/// error.
pub fn read_bounded(reader: &mut impl Read, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // Sized once and never grown, so that no reallocation leaves a copy of the secret behind.
    let mut buffer = Zeroizing::new(vec![0_u8; max.saturating_add(1)]);
    let mut filled = 0_usize;
    loop {
        let Some(free) = buffer.get_mut(filled..).filter(|free| !free.is_empty()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("more than {max} bytes"),
            ));
        };
        let read = match reader.read(free) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            break;
        }
        filled = filled.saturating_add(read);
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Reads an answer to a question from `input`, without its line end and trimmed, at most [`MAX_ANSWER`]
/// bytes. When `input` is a terminal, what was typed on it and not read yet is discarded first
/// (`tcflush(TCIFLUSH)`), so that only a line typed after the question answers it; an error to discard
/// is an error to answer. A secret read from the terminal needs no such call: `authority::read_terminal`
/// turns echo off with `TCSAFLUSH`, which discards the same.
fn answer_from(input: impl AsFd, terminal: bool) -> io::Result<String> {
    if terminal {
        rustix::termios::tcflush(&input, rustix::termios::QueueSelector::IFlush)?;
    }
    let line = authority::read_line(&mut Raw(input.as_fd()), MAX_ANSWER)?;
    Ok(String::from_utf8_lossy(&line).trim().to_owned())
}

/// Keeps this process out of core dumps, for the commands that hold a secret: the unsealed authority key,
/// a join token, a spoke's keys. The process is made non-dumpable (`PR_SET_DUMPABLE` 0), and its core size
/// limit is set to 0, because with `fs.suid_dumpable` at 2, which systemd sets, a non-dumpable process is
/// still dumped for root, and systemd-coredump stores nothing for a limit of 0. Release builds abort on a
/// panic, so a bug in such a command must not leave the key in a file.
pub fn no_core_dumps() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .context("setting the core size limit to 0")?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable).context("making the process non-dumpable")?;
    Ok(())
}

/// A descriptor read with `read(2)`: standard input past the buffer of `std::io::Stdin`, which would keep a
/// copy of a secret that nothing wipes, and could hold a line typed ahead of a question.
struct Raw<'fd>(BorrowedFd<'fd>);

impl Read for Raw<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        Ok(rustix::io::read(self.0, buffer)?)
    }
}

/// The process's standard input and controlling terminal.
#[derive(Debug)]
pub struct SystemConsole {
    terminal: bool,
    output_terminal: bool,
}

impl SystemConsole {
    /// Standard input as it is now.
    pub fn new() -> Self {
        Self {
            terminal: io::stdin().is_terminal(),
            output_terminal: io::stdout().is_terminal(),
        }
    }
}

impl Default for SystemConsole {
    fn default() -> Self {
        Self::new()
    }
}

impl Console for SystemConsole {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn can_ask(&self) -> bool {
        self.terminal && self.output_terminal
    }

    fn read_to_end(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        let stdin = io::stdin();
        read_bounded(&mut Raw(stdin.as_fd()), max)
    }

    fn read_answer(&mut self) -> io::Result<String> {
        answer_from(io::stdin(), self.terminal)
    }

    fn read_hidden(&mut self, prompt: &str, max: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        authority::read_terminal(prompt, max)
    }
}

/// A standard input with fixed content, for tests and the simulator: a terminal whose lines are the
/// answers, or a pipe.
#[derive(Debug)]
pub struct Scripted {
    terminal: bool,
    output_terminal: bool,
    input: io::Cursor<Zeroizing<Vec<u8>>>,
}

impl Scripted {
    /// A terminal on which `input` is typed: answers and hidden secrets are its lines, in order.
    pub fn terminal(input: Vec<u8>) -> Self {
        Self {
            terminal: true,
            output_terminal: true,
            input: io::Cursor::new(Zeroizing::new(input)),
        }
    }

    /// A terminal on which `input` is typed, with standard output sent to a file or a pipe.
    pub fn terminal_output_redirected(input: Vec<u8>) -> Self {
        Self {
            terminal: true,
            output_terminal: false,
            input: io::Cursor::new(Zeroizing::new(input)),
        }
    }

    /// A pipe, a file or `/dev/null` that holds `input`.
    pub fn piped(input: Vec<u8>) -> Self {
        Self {
            terminal: false,
            output_terminal: false,
            input: io::Cursor::new(Zeroizing::new(input)),
        }
    }
}

impl Console for Scripted {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn can_ask(&self) -> bool {
        self.terminal && self.output_terminal
    }

    fn read_to_end(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        read_bounded(&mut self.input, max)
    }

    fn read_answer(&mut self) -> io::Result<String> {
        let line = authority::read_line(&mut self.input, MAX_ANSWER)?;
        Ok(String::from_utf8_lossy(&line).trim().to_owned())
    }

    fn read_hidden(&mut self, _prompt: &str, max: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        anyhow::ensure!(self.terminal, "no terminal to read from");
        Ok(authority::read_line(&mut self.input, max)?)
    }
}

/// What a command runs with besides its arguments (see the [module documentation](self)).
pub struct Runner<'a> {
    /// The wall clock.
    pub clock: Clock,
    /// Standard input.
    pub console: &'a mut dyn Console,
    /// Where keys, the mesh id and invite seeds come from.
    pub random: Random,
}

impl fmt::Debug for Runner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runner")
            .field("clock", &self.clock)
            .field("terminal", &self.console.is_terminal())
            .field("random", &self.random)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounded_read_takes_up_to_the_bound_and_refuses_one_byte_more() {
        let mut input: &[u8] = b"0123456789";
        assert_eq!(read_bounded(&mut input, 10).unwrap().as_slice(), b"0123456789");
        let mut input: &[u8] = b"0123456789";
        let err = read_bounded(&mut input, 9).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut input: &[u8] = b"";
        assert_eq!(read_bounded(&mut input, 4).unwrap().as_slice(), b"");
    }

    #[test]
    fn a_scripted_terminal_answers_line_by_line_and_a_pipe_hides_nothing() {
        let mut terminal = Scripted::terminal(b"yes\nsecret\n".to_vec());
        assert!(terminal.is_terminal());
        assert_eq!(terminal.read_answer().unwrap(), "yes");
        assert_eq!(
            terminal.read_hidden("token: ", 100).unwrap().as_slice(),
            b"secret"
        );
        let mut pipe = Scripted::piped(b"hpk1.x\n".to_vec());
        assert!(!pipe.is_terminal());
        let _err = pipe.read_hidden("token: ", 100).unwrap_err();
        assert_eq!(pipe.read_to_end(100).unwrap().as_slice(), b"hpk1.x\n");
    }

    #[test]
    fn a_line_typed_ahead_of_a_question_does_not_answer_it() {
        use std::fs::File;
        use std::sync::atomic::{AtomicBool, Ordering};

        use rustix::fs::{Mode, OFlags};
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let terminal = File::from(
            rustix::fs::open(name.as_c_str(), OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap(),
        );
        let pause = || std::thread::sleep(std::time::Duration::from_millis(100));

        // A line typed before the question, which the terminal's line discipline takes from the master side
        // on a kernel worker; without the discard, it would be the answer.
        rustix::io::write(&master, b"yes\n").unwrap();
        assert_eq!(answer_from(&terminal, false).unwrap(), "yes");
        rustix::io::write(&master, b"yes\n").unwrap();
        pause();
        // On a terminal it is discarded, and a line typed after the question answers it. No signal can mark
        // the discard from outside, so the typist types its line until the answer is read; the master side
        // stays open until then, because closing it hangs the terminal up.
        let answered = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !answered.load(Ordering::Relaxed) {
                    pause();
                    rustix::io::write(&master, b"no\n").unwrap();
                }
            });
            let answer = answer_from(&terminal, true);
            answered.store(true, Ordering::Relaxed);
            assert_eq!(answer.unwrap(), "no");
        });
    }

    #[test]
    fn the_process_is_kept_out_of_core_dumps() {
        use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

        no_core_dumps().unwrap();
        assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }

    #[test]
    fn a_clock_reads_its_function() {
        let clock = Clock::from_fn(|| WallTime::from(42));
        assert_eq!(clock.now(), WallTime::from(42));
        assert!(format!("{clock:?}").contains("42"));
    }
}
