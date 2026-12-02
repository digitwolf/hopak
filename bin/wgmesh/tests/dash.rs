//! `wgmesh dash` against a real agent and a real coordinator, on sockets in a temporary directory: what it
//! shows of their status, the command lines its keys make run by the `wgmesh` binary and change the
//! roster, and the binary itself on a pseudo-terminal, which it draws, answers keys on and gives back.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs::File;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustix::termios::LocalModes;
use wgmesh::args::Paths;
use wgmesh::dash::{self, App, Effect};

use common::{AgentTask, ControlCoord, CoordTask, Rig};

/// The binary the dashboard runs its commands with.
const WGMESH: &str = env!("CARGO_BIN_EXE_wgmesh");

/// The screen of `app` as text, one line per row.
fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
    terminal
        .draw(|frame| dash::draw(frame, app, Instant::now()))
        .unwrap();
    let buffer = terminal.backend().buffer();
    let mut text = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            text.push_str(buffer[(x, y)].symbol());
        }
        text.push('\n');
    }
    text
}

fn press(app: &mut App, code: KeyCode) -> Option<Effect> {
    app.on_key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn ctrl(app: &mut App, c: char) -> Option<Effect> {
    app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

fn path_args(paths: &Paths) -> Vec<String> {
    vec![
        "--agent-socket".into(),
        paths.agent_socket.display().to_string(),
        "--coord-socket".into(),
        paths.coord_socket.display().to_string(),
        "--admin-dir".into(),
        paths.admin_dir.display().to_string(),
    ]
}

/// Runs the command an effect asks for with the `wgmesh` binary, as the dashboard does, with the rig's
/// passphrase file in place of the terminal's prompt; its output, if it succeeded.
async fn run(rig: &Rig, effect: Option<Effect>) -> String {
    let Some(Effect::Run(command)) = effect else {
        panic!("no command: {effect:?}");
    };
    let output = tokio::process::Command::new(WGMESH)
        .args(path_args(&rig.paths))
        .args(&command.args)
        .arg("--passphrase-file")
        .arg(&rig.passphrase)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    let text =
        String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{} failed:\n{text}",
        command.command_line()
    );
    text
}

/// The status of the rig's agent, read into `app` as the dashboard reads it.
async fn refresh(rig: &Rig, app: &mut App) {
    let status = wgmesh::status::fetch(&rig.paths.agent_socket).await;
    app.on_status(status, Instant::now());
}

#[tokio::test(flavor = "current_thread")]
async fn the_dashboard_shows_the_agent_and_its_keys_change_the_roster_through_the_binary() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone", None).await.unwrap();

    let mut app = App::new(&rig.paths.agent_socket.display().to_string());
    refresh(&rig, &mut app).await;
    let overview = screen(&app);
    for needle in ["hub", "node 1", "roster 2", "coordinator", "connected"] {
        assert!(overview.contains(needle), "{needle}:\n{overview}");
    }
    press(&mut app, KeyCode::Char('3'));
    let spokes = screen(&app);
    assert!(spokes.contains("phone") && spokes.contains("active"), "{spokes}");

    // Renew the selected spoke for 30 days: r, the expiry field, a new value, enter.
    assert_eq!(press(&mut app, KeyCode::Char('r')), None);
    press(&mut app, KeyCode::Tab);
    ctrl(&mut app, 'u');
    for c in "30d".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    let out = run(&rig, press(&mut app, KeyCode::Enter)).await;
    assert!(out.contains("signed: roster 3"), "{out}");
    refresh(&rig, &mut app).await;
    let spokes = screen(&app);
    assert!(spokes.contains("roster 3"), "{spokes}");
    assert!(spokes.contains("renewed 1 time(s)"), "{spokes}");
    assert!(spokes.contains("30 d") || spokes.contains("29 d"), "{spokes}");

    // Add a spoke from the menu, by its name.
    press(&mut app, KeyCode::Char(' '));
    for c in "add a".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    for c in "tablet".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    let out = run(&rig, press(&mut app, KeyCode::Enter)).await;
    assert!(
        out.contains("[Interface]"),
        "the configuration is printed on the terminal:\n{out}"
    );
    refresh(&rig, &mut app).await;
    assert!(screen(&app).contains("tablet"));

    // Remove the first spoke: x asks, y runs.
    press(&mut app, KeyCode::Char('g'));
    assert_eq!(press(&mut app, KeyCode::Char('x')), None);
    assert!(screen(&app).contains("Remove device phone for good?"));
    run(&rig, press(&mut app, KeyCode::Char('y'))).await;
    refresh(&rig, &mut app).await;
    let spokes = screen(&app);
    // No row names the phone; the table's title and the tips may say "phone" in general.
    let rows_name_phone = spokes
        .lines()
        .any(|line| line.contains("●  phone ") || line.contains("○  phone "));
    assert!(spokes.contains("roster 5") && !rows_name_phone, "{spokes}");
    assert_eq!(
        rig.coordinator_serial().await,
        5,
        "the binary handed the roster to the coordinator too"
    );

    agent.stop().await;
    coord.stop().await;
}

/// What the binary has written on the pseudo-terminal so far.
#[derive(Clone, Default)]
struct Screen(Arc<Mutex<Vec<u8>>>);

impl Screen {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// A mark: how much has been written so far.
    fn mark(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// What was written since `mark`.
    fn since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()[mark..]).into_owned()
    }

    /// Waits until `needle` is written after `mark`.
    async fn wait_for(&self, mark: usize, needle: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !self.since(mark).contains(needle) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{needle:?} never came:\n{}",
                self.since(mark)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// A pseudo-terminal of 140 by 40: its master side, and its terminal side.
fn pty() -> (OwnedFd, File) {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{Winsize, tcsetwinsize};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal =
        File::from(rustix::fs::open(name.as_c_str(), OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap());
    let size = Winsize {
        ws_row: 40,
        ws_col: 140,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    tcsetwinsize(&terminal, size).unwrap();
    (master, terminal)
}

/// Opens the invite form on the members tab, runs `admin invite name` from it and interrupts it: at its
/// passphrase prompt, or, when `signed`, once it signed and waits for the redemption. The dashboard
/// reports the interrupt and takes the screen back.
async fn interrupt_invite(shown: &Screen, master: &OwnedFd, name: &str, signed: bool) {
    let type_in = |keys: &[u8]| rustix::io::write(master, keys).unwrap();
    let mark = shown.mark();
    type_in(b"i");
    shown.wait_for(mark, "Invite a computer").await;
    type_in(format!("{name}\r").as_bytes());
    shown.wait_for(mark, "passphrase of the authority key: ").await;
    if signed {
        type_in(b"a passphrase for the test\n");
        shown.wait_for(mark, "waiting for the redemption").await;
    }
    type_in(b"\x03");
    shown.wait_for(mark, "press enter to go back").await;
    assert!(shown.since(mark).contains("SIGINT"), "{}", shown.since(mark));
    let mark = shown.mark();
    type_in(b"\n");
    shown
        .wait_for(mark, &format!("wgmesh admin invite {name} --expires 15m: signal"))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_binary_draws_on_a_terminal_answers_keys_and_gives_the_terminal_back() {
    // A hub whose record publishes a LAN address, so that an invite can name a way to reach it.
    let rig = Rig::new();
    let coord = ControlCoord::start(rig.path());
    let agent = AgentTask::start_with(rig.path(), Some(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])).await;
    rig.init().await;
    rig.spoke_add("phone", None).await.unwrap();
    let (master, terminal) = pty();
    // The terminal is the dashboard's controlling terminal, as a login's is, so that the commands it runs
    // read the passphrase from /dev/tty and an interrupt typed on it reaches them.
    let mut child = tokio::process::Command::new("setsid")
        .args(["--ctty", "--wait", WGMESH])
        .args(path_args(&rig.paths))
        .arg("dash")
        .stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::from(terminal.try_clone().unwrap()))
        .stderr(Stdio::from(terminal))
        .spawn()
        .unwrap();
    // The child holds the terminal side alone now, so the master reads an error once the child is gone.
    let shown = Screen::default();
    let reader = {
        let shown = shown.clone();
        let master = master.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read) = rustix::io::read(&master, &mut buffer) {
                if read == 0 {
                    break;
                }
                shown.0.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        })
    };

    let type_in = |keys: &[u8]| rustix::io::write(&master, keys).unwrap();
    shown.wait_for(0, "\u{1b}[?1049h").await;
    shown.wait_for(0, "Overview").await;
    shown.wait_for(0, "roster").await;
    shown.wait_for(0, "hub").await;
    type_in(b"3");
    shown.wait_for(0, "phone").await;

    // Renew the phone: the dashboard leaves the terminal to wgmesh, whose prompt gets the passphrase.
    let mark = shown.mark();
    type_in(b"r");
    shown.wait_for(mark, "Renew a device").await;
    type_in(b"\r");
    shown.wait_for(mark, "passphrase of the authority key: ").await;
    type_in(b"a passphrase for the test\n");
    shown.wait_for(mark, "press enter to go back").await;
    assert!(
        shown.since(mark).contains("signed: roster 3"),
        "{}",
        shown.since(mark)
    );
    let mark = shown.mark();
    type_in(b"\n");
    // The screen is drawn whole on the way back, so the notice is one run of text; what changes after it
    // is drawn cell by cell.
    shown
        .wait_for(mark, "✓ wgmesh admin device renew phone --expires 180d")
        .await;
    let status = rig.status().await;
    assert_eq!(status["roster"]["serial"], 3);
    assert_eq!(status["spokes"][0]["renewals"], 1);

    // An invite waits for its redemption; an interrupt ends it and leaves the dashboard running. One at
    // the passphrase prompt ends the command while the terminal's echo is off.
    type_in(b"2");
    interrupt_invite(&shown, &master, "box9", true).await;
    interrupt_invite(&shown, &master, "box8", false).await;
    type_in(b"q");
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("the dashboard ends on q")
        .unwrap();
    assert!(status.success(), "{status}:\n{}", shown.text());
    reader.join().unwrap();
    let modes = rustix::termios::tcgetattr(&master).unwrap();
    assert!(
        modes.local_modes.contains(LocalModes::ECHO | LocalModes::ICANON),
        "the terminal is given back as it was: {:?}",
        modes.local_modes
    );
    let text = shown.text();
    let left = text.rfind("\u{1b}[?1049l").expect("the alternate screen is left");
    assert!(left > text.rfind("phone").unwrap(), "it is left at the end");

    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_binary_refuses_to_draw_without_a_terminal() {
    let rig = Rig::new();
    let output = tokio::process::Command::new(WGMESH)
        .args(path_args(&rig.paths))
        .arg("dash")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("needs a terminal"), "{error}");
}
