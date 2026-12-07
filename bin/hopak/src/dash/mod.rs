//! `hopak dash`: the node's state at a glance, and the admin commands one key away (DESIGN.md sections
//! 4.6 and 15.5, decision-log row 134). A terminal dashboard in the manner of Omarchy's terminal apps, in
//! its Tokyo Night colours: the node, its roster, its coordinator, its members and spokes (shown as
//! devices, the word a user knows; decision-log row 136) with their handshakes and traffic, and the
//! doctor's checks, read from the agent's status every two seconds, with a tip line that says what to do
//! next. A Graph tab draws the mesh as this computer sees it, and Enter on a row or a node offers what can be
//! done with it. `hopak admin` without a command opens the dashboard with its menu open ([`Start`]).
//!
//! | Need | Use |
//! |---|---|
//! | Run the dashboard on this terminal | [`run`], [`Start`] |
//! | The state, and what a key does to it | [`App`], [`Effect`] |
//! | Draw the state | [`draw`] |
//! | Read a status document | [`model::Snapshot`] |
//! | The forms and the command lines they make | [`form`] |
//! | The tip line: what to do next, in plain words | `tips` |
//! | The mesh as a graph, and drawing it | `graph`, `graph_view` |
//! | What Enter offers on a row or a node | `actions` |
//!
//! # Guarantees
//!
//! - **The dashboard holds no secret.** It reads the agent's status, which names keys by their public
//!   halves, and runs the host checks of `doctor`, which read. A change runs `hopak` itself as a child on
//!   the terminal (the same binary, with the same sockets and admin directory), which asks for the
//!   passphrase, prints a spoke's configuration or a join token and keeps itself out of core dumps as it
//!   does when typed. The authority key is unsealed in that process alone, as section 4.6 has it, and
//!   nothing the child writes passes through the dashboard.
//! - **Nothing reads the terminal while a command runs.** Keys are read on the dashboard's thread alone,
//!   between draws, and that thread waits for the child; so a passphrase typed for the child reaches the
//!   child. An interrupt typed while it runs ends the child, not the dashboard.
//! - **A command line is checked before it runs** by the parser of the binary that will run it
//!   ([`form::check`]); one that removes something for good is asked about once more.
//! - **The agent is never waited on by the screen.** A thread of its own asks the agent, one question at
//!   a time and each under a time-out, so a coordinator that is slow to answer the agent slows no key.
//! - **The terminal is given back** on every way out: at the end, on an error, and on a panic, through
//!   the hook `ratatui::try_init` installs, which runs before the release build aborts; and with the
//!   modes it had, also after a command that was interrupted while its echo was off.

use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::process::{Command, ExitStatus};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use hopak_host::doctor::Finding;
use ratatui::DefaultTerminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use ratatui::crossterm::{cursor, execute, terminal};
use rustix::termios;
use serde_json::Value;
use tokio::runtime::Runtime;
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::args::{DashArgs, Paths};
use crate::{doctor, status};

mod actions;
pub mod app;
pub mod form;
mod graph;
mod graph_view;
pub mod model;
mod theme;
mod tips;
mod ui;

pub use app::{App, Effect, Run, Tab};
pub use ui::draw;

/// How long the agent may take to answer one status question. Its own wait on the coordinator is shorter.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The bound of each queue between the screen and the thread that asks the agent. A request that does not
/// fit is dropped: the ones queued already will bring what it asks for.
const QUEUE: usize = 16;
/// How long the screen waits for a key before it looks for news; also the shortest redraw interval.
const POLL: Duration = Duration::from_millis(100);
/// How often the screen is drawn without news, so that the ages it shows move on.
const REDRAW: Duration = Duration::from_secs(1);

/// What the dashboard shows first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The Overview tab: `hopak dash`.
    Overview,
    /// The menu of every action, the commands that change the mesh among them: `hopak admin` without a
    /// command.
    AdminMenu,
}

/// What the screen asks of the thread that talks to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    Refresh,
    Doctor,
}

/// What that thread brings back.
#[derive(Debug)]
enum Update {
    Status(anyhow::Result<Value>),
    Checks(Vec<Finding>),
}

/// Runs the dashboard on this terminal until the owner quits, with `runtime` for the questions to the
/// agent and the host checks, showing `start` first.
pub fn run(runtime: Runtime, paths: &Paths, args: DashArgs, start: Start) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        match start {
            Start::Overview => bail!(
                "hopak dash needs a terminal; hopak status prints the status as text, and --json as JSON"
            ),
            Start::AdminMenu => bail!(
                "hopak admin without a command opens the dashboard, which needs a terminal; hopak admin \
                 --help lists the commands"
            ),
        }
    }
    // From here on an interrupt is the runtime's to take, so that one typed while a command runs on the
    // terminal ends the command and not the dashboard. Raw mode delivers Ctrl-C to the dashboard as a key.
    let interrupts = runtime
        .block_on(async { signal(SignalKind::interrupt()) })
        .context("taking the interrupt signal")?;
    let (requests, inbox) = mpsc::sync_channel(QUEUE);
    let (outbox, updates) = mpsc::sync_channel(QUEUE);
    let agent_socket = paths.agent_socket.clone();
    let interval = Duration::from_secs(args.interval);
    // The thread ends when the screen drops `requests`; the process does not wait for it, so a question
    // still in flight at the end delays nothing.
    thread::Builder::new()
        .name("dash-agent".to_owned())
        .spawn(move || ask_agent(&runtime, interrupts, &agent_socket, interval, &inbox, &outbox))
        .context("starting the thread that asks the agent")?;

    let socket = paths.agent_socket.display().to_string();
    let mut app = match start {
        Start::Overview => App::new(&socket),
        Start::AdminMenu => App::with_menu(&socket),
    };
    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(error) => {
            let _best_effort = ratatui::try_restore();
            return Err(error).context("setting up the terminal");
        }
    };
    let result = event_loop(&mut terminal, &mut app, paths, &requests, &updates);
    let shown = terminal.show_cursor();
    let restored = ratatui::try_restore();
    result?;
    shown.context("showing the cursor")?;
    restored.context("giving the terminal back")?;
    Ok(())
}

/// The thread that asks the agent: its status at every interval and on request, the host checks on
/// request. It ends when the screen is gone.
fn ask_agent(
    runtime: &Runtime,
    _interrupts: Signal,
    agent_socket: &std::path::Path,
    interval: Duration,
    inbox: &Receiver<Request>,
    outbox: &SyncSender<(Update, Instant)>,
) {
    let mut last = Value::Null;
    let mut next = Instant::now();
    loop {
        let request = match inbox.recv_timeout(next.saturating_duration_since(Instant::now())) {
            Ok(request) => request,
            Err(RecvTimeoutError::Timeout) => Request::Refresh,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let update = match request {
            Request::Refresh => {
                // The time-out is made inside the runtime: its timer needs the runtime's driver.
                let answer = runtime.block_on(async {
                    tokio::time::timeout(FETCH_TIMEOUT, status::fetch(agent_socket)).await
                });
                let status = match answer {
                    Ok(Ok(mut doc)) => {
                        status::attach_cached_update(
                            &mut doc,
                            std::path::Path::new(hopak_update::state::DEFAULT_STATE_DIR),
                        );
                        Ok(doc)
                    }
                    Ok(Err(err)) => Err(err),
                    Err(_) => Err(anyhow::anyhow!(
                        "the local agent did not answer within {} s",
                        FETCH_TIMEOUT.as_secs()
                    )),
                };
                if let Ok(status) = &status {
                    last.clone_from(status);
                }
                let now = Instant::now();
                next = now.checked_add(interval).unwrap_or(now);
                Update::Status(status)
            }
            Request::Doctor => {
                let facts = doctor::NodeFacts::from_status(&last);
                Update::Checks(runtime.block_on(doctor::host_findings(facts)))
            }
        };
        if outbox.send((update, Instant::now())).is_err() {
            return;
        }
    }
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    paths: &Paths,
    requests: &SyncSender<Request>,
    updates: &Receiver<(Update, Instant)>,
) -> anyhow::Result<()> {
    let mut drawn: Option<Instant> = None;
    let mut dirty = true;
    loop {
        while let Ok((update, at)) = updates.try_recv() {
            match update {
                Update::Status(status) => app.on_status(status, at),
                Update::Checks(findings) => app.on_checks(findings),
            }
            dirty = true;
        }
        let now = Instant::now();
        if dirty || drawn.is_none_or(|at| now.saturating_duration_since(at) >= REDRAW) {
            terminal.draw(|frame| draw(frame, app, now)).context("drawing")?;
            drawn = Some(now);
            dirty = false;
        }
        if !event::poll(POLL).context("waiting for a key")? {
            continue;
        }
        let effect = match event::read().context("reading a key")? {
            Event::Key(key) if key.kind == KeyEventKind::Press => app.on_key(key),
            _ => None,
        };
        dirty = true;
        match effect {
            None => {}
            Some(Effect::Quit) => return Ok(()),
            Some(Effect::Refresh) => {
                let _best_effort = requests.try_send(Request::Refresh);
            }
            Some(Effect::Doctor) => {
                if requests.try_send(Request::Doctor).is_err() {
                    app.checks = app::Checks::NotRun;
                }
            }
            Some(Effect::Run(command)) => {
                let outcome = on_terminal(terminal, paths, &command)?;
                app.on_finished(&command, &outcome);
                let _best_effort = requests.try_send(Request::Refresh);
                if command.args.first().map(String::as_str) == Some("setup") {
                    let _best_effort = requests.try_send(Request::Doctor);
                }
            }
        }
    }
}

/// The options that point a child `hopak` at the dashboard's own sockets and admin directory.
fn path_args(paths: &Paths) -> Vec<OsString> {
    vec![
        "--agent-socket".into(),
        paths.agent_socket.clone().into_os_string(),
        "--coord-socket".into(),
        paths.coord_socket.clone().into_os_string(),
        "--admin-dir".into(),
        paths.admin_dir.clone().into_os_string(),
    ]
}

/// Leaves the screen to `hopak` with the command's arguments, on the terminal as it was before the
/// dashboard, waits for it and for the owner to come back, and takes the screen again. The outcome is
/// whether the command succeeded, or why it could not run; an error is one of the terminal's.
fn on_terminal(
    terminal: &mut DefaultTerminal,
    paths: &Paths,
    command: &Run,
) -> anyhow::Result<io::Result<ExitStatus>> {
    const ACCENT: Color = Color::Rgb {
        r: 0x7A,
        g: 0xA2,
        b: 0xF7,
    };
    let mut stdout = io::stdout();
    terminal::disable_raw_mode().context("leaving raw mode")?;
    // The modes the owner's shell left. A command interrupted at its passphrase prompt dies with echo
    // off, and raw mode would then keep the modes without echo as the ones to give back at the end.
    let modes = termios::tcgetattr(io::stdin()).context("reading the terminal's modes")?;
    execute!(
        stdout,
        terminal::LeaveAlternateScreen,
        cursor::Show,
        Print("\n"),
        SetForegroundColor(ACCENT),
        SetAttribute(Attribute::Bold),
        Print(format!("── {} ──\n\n", command.command_line())),
        SetAttribute(Attribute::Reset),
        ResetColor,
    )
    .context("leaving the screen")?;
    if let Some(preface) = command.preface() {
        execute!(stdout, Print(format!("{preface}\n\n"))).context("saying what happens")?;
    }
    let outcome = std::env::current_exe().and_then(|program| {
        Command::new(program)
            .args(path_args(paths))
            .args(&command.args)
            .status()
    });
    termios::tcsetattr(io::stdin(), termios::OptionalActions::Now, &modes)
        .context("giving the terminal its modes back")?;
    let (line, color) = match &outcome {
        Ok(status) if status.success() => ("\n✓ done".to_owned(), Color::Green),
        Ok(status) => (format!("\n✗ {status}"), Color::Red),
        Err(error) => (format!("\n✗ cannot run hopak: {error}"), Color::Red),
    };
    execute!(
        stdout,
        SetForegroundColor(color),
        Print(line),
        ResetColor,
        Print("\n\npress enter to go back to the dashboard "),
    )
    .context("reporting the command")?;
    stdout.flush().context("reporting the command")?;
    let mut answer = String::new();
    // An error to read standard input means there is no one to wait for.
    let _no_stdin = io::stdin().read_line(&mut answer);
    terminal::enable_raw_mode().context("entering raw mode")?;
    execute!(
        stdout,
        terminal::EnterAlternateScreen,
        terminal::Clear(terminal::ClearType::All),
        cursor::Hide,
    )
    .context("taking the screen again")?;
    // A new terminal on the cleared screen draws every cell again. `Terminal::clear` would do the same
    // but asks the terminal where its cursor is, and one that is slow to answer ends the dashboard.
    *terminal =
        ratatui::Terminal::new(CrosstermBackend::new(io::stdout())).context("taking the screen again")?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_is_pointed_at_the_dashboards_own_sockets() {
        let paths = Paths {
            agent_socket: "/tmp/rig/agent.sock".into(),
            coord_socket: "/tmp/rig/admin.sock".into(),
            admin_dir: "/tmp/rig/admin".into(),
        };
        let args = path_args(&paths);
        assert_eq!(
            args,
            [
                "--agent-socket",
                "/tmp/rig/agent.sock",
                "--coord-socket",
                "/tmp/rig/admin.sock",
                "--admin-dir",
                "/tmp/rig/admin"
            ]
        );
        let mut line: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        line.extend(["admin", "device", "rm", "phone"].map(str::to_owned));
        let Ok(crate::args::Command::Admin(_)) = form::check(&line) else {
            panic!("the paths come before the command: {line:?}");
        };
    }
}
