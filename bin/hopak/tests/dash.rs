//! `hopak dash` against a real agent and a real coordinator, on sockets in a temporary directory: what it
//! shows of their status, the command lines its keys make run by the `hopak` binary and change the
//! roster, and the binary itself on a pseudo-terminal, which it draws, answers keys on and gives back. The
//! Graph tab and the actions of Enter are drawn from status documents of the tests' own.
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::process::Stdio;
use std::time::{Duration, Instant};

use hopak::dash::{self, App, Effect};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustix::termios::LocalModes;

use common::{AgentTask, ControlCoord, CoordTask, Rig, Screen, path_args, pty};

/// The binary the dashboard runs its commands with.
const HOPAK: &str = env!("CARGO_BIN_EXE_hopak");

/// The screen of `app` as text, one line per row.
fn screen(app: &App) -> String {
    sized(app, 140, 40)
}

/// The screen of `app` on a terminal of `width` by `height`, as text, one line per row.
fn sized(app: &App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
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

/// Runs the command an effect asks for with the `hopak` binary, as the dashboard does, with the rig's
/// passphrase file in place of the terminal's prompt; its output, if it succeeded.
async fn run(rig: &Rig, effect: Option<Effect>) -> String {
    let Some(Effect::Run(command)) = effect else {
        panic!("no command: {effect:?}");
    };
    let output = tokio::process::Command::new(HOPAK)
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
    let status = hopak::status::fetch(&rig.paths.agent_socket).await;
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

/// Opens the invite form on the members tab, runs `admin invite name` from it and interrupts it: at its
/// passphrase prompt, or, when `signed`, once it signed and waits for the redemption. The dashboard
/// reports the interrupt and takes the screen back.
async fn interrupt_invite(shown: &Screen, master: &OwnedFd, name: &str, signed: bool) {
    let type_in = |keys: &[u8]| rustix::io::write(master, keys).unwrap();
    let mark = shown.mark();
    type_in(b"i");
    shown.wait_for(mark, "Invite a computer").await;
    type_in(format!("{name}\r").as_bytes());
    // The dashboard says what is going to happen before the command asks for anything.
    let preface = "What happens now: hopak asks for the mesh passphrase and prints a join token for";
    shown.wait_for(mark, &format!("{preface} {name}.")).await;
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
        .wait_for(mark, &format!("hopak admin invite {name} --expires 15m: signal"))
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
        .args(["--ctty", "--wait", HOPAK])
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

    // Renew the phone: the dashboard leaves the terminal to hopak, whose prompt gets the passphrase.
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
        .wait_for(mark, "✓ hopak admin device renew phone --expires 180d")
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

/// Row 142, as it was found on a hub: with the only other agent node silent, the remove key's command
/// names it and asks, on the terminal the dashboard hands it, and yes removes the device.
#[tokio::test(flavor = "current_thread")]
async fn the_remove_key_asks_about_a_silent_agent_node_and_yes_removes_the_device() {
    let rig = Rig::new();
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    rig.spoke_add("phone", None).await.unwrap();
    common::a_second_member(&rig).await;
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    let (master, terminal) = pty();
    let mut child = tokio::process::Command::new("setsid")
        .args(["--ctty", "--wait", HOPAK])
        .args(path_args(&rig.paths))
        .arg("dash")
        .stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::from(terminal.try_clone().unwrap()))
        .stderr(Stdio::from(terminal))
        .spawn()
        .unwrap();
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
    shown.wait_for(0, "roster").await;
    type_in(b"3");
    shown.wait_for(0, "phone").await;
    let mark = shown.mark();
    type_in(b"x");
    shown.wait_for(mark, "Remove device phone for good?").await;
    type_in(b"y");
    shown.wait_for(mark, "passphrase of the authority key: ").await;
    type_in(b"a passphrase for the test\n");
    shown
        .wait_for(mark, "\"box2\" (node 5) has not been heard from")
        .await;
    shown.wait_for(mark, "Go on anyway? type yes: ").await;
    type_in(b"yes\n");
    shown.wait_for(mark, "press enter to go back").await;
    assert!(
        shown.since(mark).contains("signed: roster 4"),
        "{}",
        shown.since(mark)
    );
    type_in(b"\n");
    shown.wait_for(mark, "✓ hopak admin device rm phone").await;
    type_in(b"q");
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("the dashboard ends on q")
        .unwrap();
    assert!(status.success(), "{status}:\n{}", shown.text());
    reader.join().unwrap();
    let status = rig.status().await;
    assert_eq!(status["roster"]["serial"], 4);
    assert_eq!(status["spokes"].as_array().map(Vec::len), Some(0), "{status}");
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_binary_refuses_to_draw_without_a_terminal() {
    let rig = Rig::new();
    let output = tokio::process::Command::new(HOPAK)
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

#[tokio::test(flavor = "current_thread")]
async fn admin_without_a_command_needs_a_terminal_too() {
    let rig = Rig::new();
    let output = tokio::process::Command::new(HOPAK)
        .args(path_args(&rig.paths))
        .arg("admin")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("hopak admin without a command opens the dashboard, which needs a terminal"),
        "{error}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn admin_without_a_command_opens_the_dashboard_with_its_menu() {
    // No agent answers on the rig's socket: the menu opens all the same, and waits for the status.
    let rig = Rig::new();
    let (master, terminal) = pty();
    let mut child = tokio::process::Command::new("setsid")
        .args(["--ctty", "--wait", HOPAK])
        .args(path_args(&rig.paths))
        .arg("admin")
        .stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::from(terminal.try_clone().unwrap()))
        .stderr(Stdio::from(terminal))
        .spawn()
        .unwrap();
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
    shown.wait_for(0, "Menu").await;
    shown.wait_for(0, "type to search").await;
    // The menu takes what is typed as its search: "quit" leaves its Quit entry, which enter takes.
    rustix::io::write(&master, b"quit\r").unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("the dashboard ends on q")
        .unwrap();
    assert!(status.success(), "{status}:\n{}", shown.text());
    reader.join().unwrap();
}

/// A hub's status, with documentation addresses only: this computer `hub` (node 1, the coordinator and a
/// gateway), the member `box2` (node 2), the `phone` and the `tablet` on the hub, and the `laptop` on
/// `box2`, which the hub knows of from the roster alone.
fn sample() -> serde_json::Value {
    serde_json::json!({
        "version": "0.1.0",
        "now": 1_800_000_000_u64,
        "node": {
            "initialised": true, "node_id": 1, "name": "hub", "roles": "coordinator,gateway",
            "wg_port": 51_821, "gw_port": 51_820, "spoke_endpoint": "hub.example.net:51820"
        },
        "roster": { "serial": 9, "members": 2, "spokes": 3, "mesh4": "192.0.2.0/24", "mtu": 1380 },
        "coordinator": { "transport": "unix", "node_id": 1, "connected": true,
                         "connected_at": 1_799_999_000_u64 },
        "netmap": { "built": true, "peers": [
            { "device": "hpk0", "key": "Ym94Mi1rZXk=", "node_id": 2, "name": "box2", "kind": "member",
              "allowed_ips": ["2001:db8::2/128", "192.0.2.2/32"], "first_endpoint": "192.0.2.20:51821" },
            { "device": "hpk-gw0", "key": "cGhvbmUta2V5", "node_id": 10, "name": "phone", "kind": "spoke",
              "allowed_ips": ["192.0.2.10/32"] },
            { "device": "hpk-gw0", "key": "dGFibGV0LWtleQ==", "node_id": 11, "name": "tablet",
              "kind": "spoke", "allowed_ips": ["192.0.2.11/32"] }
        ] },
        "devices": [
            { "device": "hpk0", "peers": [
                { "key": "Ym94Mi1rZXk=", "endpoint": "192.0.2.20:51821", "handshake_age_s": 40,
                  "rx_bytes": 204_800, "tx_bytes": 102_400 }
            ] },
            { "device": "hpk-gw0", "peers": [
                { "key": "cGhvbmUta2V5", "endpoint": "192.0.2.30:40000", "handshake_age_s": 25,
                  "rx_bytes": 5_000_000, "tx_bytes": 70_000 },
                { "key": "dGFibGV0LWtleQ==", "endpoint": "192.0.2.31:40001", "handshake_age_s": 1500,
                  "rx_bytes": 1000, "tx_bytes": 2000 }
            ] }
        ],
        "spokes": [
            { "node_id": 10, "name": "phone", "gateway": 1, "key": "cGhvbmUta2V5",
              "not_after": 1_815_552_000_u64, "days_left": 180, "expiry_soon": false, "renewals": 1,
              "standing": "active", "psk_held": true, "installed": true },
            { "node_id": 11, "name": "tablet", "gateway": 1, "key": "dGFibGV0LWtleQ==",
              "not_after": 1_800_864_000_u64, "days_left": 10, "expiry_soon": true, "renewals": 0,
              "standing": "active", "psk_held": true, "installed": true },
            { "node_id": 12, "name": "laptop", "gateway": 2, "key": "bGFwdG9wLWtleQ==",
              "not_after": 1_807_776_000_u64, "days_left": 90, "expiry_soon": false, "renewals": 0,
              "standing": "active", "psk_held": false, "installed": false }
        ]
    })
}

/// The sample hub with `count` devices of its own, `dev0` to the last, that never connected.
fn crowded(count: usize) -> serde_json::Value {
    let mut status = sample();
    status["spokes"] = (0..count)
        .map(|n| {
            serde_json::json!({ "node_id": 100 + n, "name": format!("dev{n}"), "gateway": 1,
                                "days_left": 90, "standing": "active", "installed": true })
        })
        .collect();
    status
}

fn graph_of(status: serde_json::Value) -> App {
    let mut app = App::new("/run/hopak/agent.sock");
    app.on_status(Ok(status), Instant::now());
    press(&mut app, KeyCode::Char('6'));
    app
}

/// The sample's dashboard on the Graph tab after two statuses two seconds apart, between which box2 and the
/// phone moved data: the hub received 20 KiB from box2 and sent it 60 KiB, and received 2 KiB from the phone
/// and sent it 400 KiB.
fn moving_sample() -> App {
    let mut app = App::new("/run/hopak/agent.sock");
    let start = Instant::now();
    let mut status = sample();
    app.on_status(Ok(status.clone()), start);
    status["devices"][0]["peers"][0]["rx_bytes"] = serde_json::json!(204_800 + 20_480);
    status["devices"][0]["peers"][0]["tx_bytes"] = serde_json::json!(102_400 + 61_440);
    status["devices"][1]["peers"][0]["rx_bytes"] = serde_json::json!(5_000_000 + 2_048);
    status["devices"][1]["peers"][0]["tx_bytes"] = serde_json::json!(70_000 + 409_600);
    app.on_status(Ok(status), start + Duration::from_secs(2));
    press(&mut app, KeyCode::Char('6'));
    app
}

/// The row of `text` that holds `needle`.
fn row_of(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("{needle:?} is not on the screen:\n{text}"))
}

#[test]
fn the_graph_tab_draws_the_mesh_from_this_computer_down_at_80_by_24_and_160_by_48() {
    let mut app = moving_sample();
    for (width, height) in [(80, 24), (160, 48)] {
        let text = sized(&app, width, height);
        for needle in [
            "6 Graph",
            "Graph: the mesh as this computer sees it",
            "this computer · hub",
            "box2",
            "phone",
            "tablet",
            "laptop",
            "roster only",
            "never",
            "1-6",
        ] {
            assert!(text.contains(needle), "{needle} at {width}x{height}:\n{text}");
        }
        let (top, middle, bottom) = (
            row_of(&text, "◆ hub"),
            row_of(&text, "box2"),
            row_of(&text, "laptop"),
        );
        assert!(
            top < middle && middle < bottom,
            "layered from the top at {width}x{height}:\n{text}"
        );
        assert_eq!(
            row_of(&text, "● phone"),
            middle,
            "the hub's devices beside its member:\n{text}"
        );
        let dotted = text
            .lines()
            .filter(|line| !line.contains("roster only"))
            .any(|line| line.contains('┄') || line.contains('┆'));
        assert!(
            dotted,
            "the roster-only edge is dotted, the legend aside:\n{text}"
        );
        assert!(
            text.contains('┬') && text.contains('┴'),
            "the lines join the boxes:\n{text}"
        );
        let strip = text
            .lines()
            .find(|line| line.contains(" ▌ hub"))
            .unwrap_or_default();
        assert!(
            strip.contains("↑ ") && strip.contains("/s") && strip.contains("this computer"),
            "the strip names the selection, its traffic first: {strip:?}"
        );
    }
    // 160 by 48: detailed boxes, with box2's address, what the hub sent it and received from it, and the
    // rates; its edge moves data now, so it is heavy.
    let text = sized(&app, 160, 48);
    for needle in [
        "hub · 192.0.2.2",
        "↑ 160.0 KiB ↓ 220.0 KiB",
        "↑ 30.0 KiB/s ↓ 10.0 KiB/s",
        "device · 192.0.2.10",
        "no traffic seen here",
        "↑ TX sent",
        "↓ RX received, as this computer counts them",
        "v compact",
    ] {
        assert!(text.contains(needle), "{needle} at 160x48:\n{text}");
    }
    let heavy = text
        .lines()
        .filter(|line| !line.contains("traffic now"))
        .any(|line| line.contains('┃') || line.contains('━'));
    assert!(heavy, "a live edge is heavy, the legend aside:\n{text}");
    // 80 by 24: three layers of detailed boxes do not fit, so the boxes are compact, and the strip keeps the
    // selected node's traffic.
    let text = sized(&app, 80, 24);
    assert!(!text.contains("hub · 192.0.2.2"), "compact boxes:\n{text}");
    assert!(
        text.contains("v detailed") && text.contains("↑ TX sent"),
        "{text}"
    );
    let strip = text
        .lines()
        .find(|line| line.contains(" ▌ hub"))
        .unwrap_or_default();
    assert!(
        strip.contains("↑ ") && strip.contains("/s"),
        "the strip: {strip:?}"
    );
    press(&mut app, KeyCode::Down);
    let strip_line = |text: &str| {
        text.lines()
            .find(|line| line.contains(" ▌ box2"))
            .unwrap_or_default()
            .to_owned()
    };
    let strip = strip_line(&sized(&app, 80, 24));
    assert!(strip.contains("192.0.2.2 · ↑ 160.0 KiB ↓ 220.0 KiB"), "{strip:?}");
    // v asks for detailed boxes all the same: the layers around the selection are shown.
    press(&mut app, KeyCode::Char('v'));
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("hub · 192.0.2.2") && text.contains("v compact"),
        "{text}"
    );
    assert!(text.contains("▼1"), "a layer below is out of sight:\n{text}");
}

#[test]
fn a_node_of_the_graph_shows_its_details_and_its_actions_on_enter() {
    let mut app = graph_of(sample());
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    let text = sized(&app, 80, 24);
    let strip = text
        .lines()
        .find(|line| line.contains(" ▌ laptop"))
        .unwrap_or_default();
    assert!(strip.contains("no traffic seen here"), "{strip:?}\n{text}");
    press(&mut app, KeyCode::Enter);
    for (width, height) in [(80, 24), (160, 48)] {
        let text = sized(&app, width, height);
        for needle in [
            "device: a phone, tablet or laptop (WireGuard app)",
            "connects to",
            "expires",
            "in 90 d on 2027-04-15 (UTC), renewed 0 time(s)",
            "Renew it, so that it can connect for longer",
            "Change the address it connects to",
            "Remove it for good",
            "esc close",
        ] {
            assert!(text.contains(needle), "{needle} at {width}x{height}:\n{text}");
        }
    }
    // The action runs the menu's command with its question.
    assert_eq!(press(&mut app, KeyCode::Char('x')), None);
    assert!(sized(&app, 80, 24).contains("Remove device laptop for good?"));
    let Some(Effect::Run(run)) = press(&mut app, KeyCode::Char('y')) else {
        panic!("a command");
    };
    assert_eq!(run.args, ["admin", "device", "rm", "laptop"]);
}

#[test]
fn a_layer_wider_than_the_screen_scrolls_around_the_selection() {
    let mut app = graph_of(crowded(30));
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("box2") && text.contains("dev0"),
        "the start of the layer:\n{text}"
    );
    assert!(!text.contains("dev29"), "{text}");
    assert!(
        text.contains("26›") && !text.contains('‹'),
        "the count of what is out of sight, on the right only:\n{text}"
    );
    press(&mut app, KeyCode::Down);
    for _ in 0..15 {
        press(&mut app, KeyCode::Right);
    }
    let text = sized(&app, 80, 24);
    assert!(text.contains("dev14"), "the selection is in sight:\n{text}");
    assert!(
        text.contains('‹') && text.contains('›'),
        "out of sight on both sides:\n{text}"
    );
    assert!(!text.contains("box2 "), "box2 scrolled out:\n{text}");
    assert!(text.contains("◆ hub"), "this computer stays at the top:\n{text}");
    press(&mut app, KeyCode::End);
    let text = sized(&app, 160, 48);
    assert!(text.contains("dev29") && text.contains('‹'), "{text}");
    for (width, height) in [(1, 1), (20, 6), (40, 12)] {
        let _ = sized(&app, width, height);
    }
}

#[test]
fn a_member_sees_the_hub_and_its_devices_from_the_roster() {
    // The sample from box2: its peer is the hub, whose thirty devices it knows from the roster alone.
    let mut status = crowded(30);
    status["node"]["node_id"] = serde_json::json!(2);
    status["node"]["name"] = serde_json::json!("box2");
    status["node"]["roles"] = serde_json::json!("");
    status["netmap"]["peers"] = serde_json::json!([
        { "device": "hpk0", "key": "aHViLWtleQ==", "node_id": 1, "name": "hub", "kind": "member",
          "allowed_ips": ["2001:db8::1/128", "192.0.2.1/32"] }
    ]);
    status["devices"] = serde_json::json!([{ "device": "hpk0", "peers": [
        { "key": "aHViLWtleQ==", "endpoint": "192.0.2.1:51821", "handshake_age_s": 30,
          "rx_bytes": 1, "tx_bytes": 2 }
    ] }]);
    let mut app = graph_of(status);
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("◆ box2") && text.contains("● hub"),
        "the hub is in sight:\n{text}"
    );
    assert!(
        text.contains('‹') && text.contains('›'),
        "its devices on both sides:\n{text}"
    );
    let dotted = text
        .lines()
        .filter(|line| !line.contains("roster only"))
        .any(|line| line.contains('┄'));
    assert!(dotted, "known from the roster:\n{text}");
    assert!(!text.contains("╰╮"), "the hub hangs straight below:\n{text}");
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    let text = sized(&app, 80, 24);
    assert!(text.contains("dev0") && text.contains(" ▌ dev0"), "{text}");
}

#[test]
fn a_computer_alone_or_in_no_mesh_has_a_graph_that_says_so() {
    let mut status = sample();
    status["netmap"]["peers"] = serde_json::json!([]);
    status["spokes"] = serde_json::json!([]);
    let text = sized(&graph_of(status), 80, 24);
    assert!(text.contains("◆ hub") && text.contains("this computer"), "{text}");
    let text = sized(
        &graph_of(serde_json::json!({ "node": { "initialised": false } })),
        80,
        24,
    );
    assert!(text.contains("This computer is in no mesh yet"), "{text}");
}

#[test]
fn enter_on_a_row_offers_its_actions_and_the_admin_menu_waits_for_the_status() {
    let mut app = App::new("/run/hopak/agent.sock");
    app.on_status(Ok(sample()), Instant::now());
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Down);
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("enter actions"),
        "the key line names enter:\n{text}"
    );
    press(&mut app, KeyCode::Enter);
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("Remove it from the mesh for good (revoke)"),
        "{text}"
    );
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Enter);
    let text = sized(&app, 80, 24);
    for needle in [
        "Renew it",
        "Change the address it connects to",
        "Remove it for good",
    ] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }

    let mut app = App::with_menu("/run/hopak/agent.sock");
    let text = sized(&app, 80, 24);
    assert!(text.contains("Menu: asking the agent"), "{text}");
    assert!(!text.contains("Create a mesh"), "{text}");
    app.on_status(Ok(sample()), Instant::now());
    let text = sized(&app, 80, 24);
    assert!(
        text.contains("Add a device") && text.contains("Invite a computer"),
        "{text}"
    );
    press(&mut app, KeyCode::Esc);
    let text = sized(&app, 80, 24);
    assert!(
        !text.contains("type to search"),
        "esc closes the menu onto the dashboard:\n{text}"
    );
}

/// The Graph tab of the sample at 120 by 36, for a person to look at: written to the file the environment
/// variable `HOPAK_DASH_SAMPLE` names, when it names one.
#[test]
fn the_graph_sample_reads_well_at_120_by_36() {
    let app = moving_sample();
    let text = sized(&app, 120, 36);
    for needle in [
        "◆ hub",
        "box2",
        "phone",
        "tablet",
        "laptop",
        "roster only",
        "192.0.2.2",
        "↑ 200.0 KiB/s ↓ 1.0 KiB/s",
    ] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
    if let Some(path) = std::env::var_os("HOPAK_DASH_SAMPLE") {
        std::fs::write(path, text).unwrap();
    }
}
