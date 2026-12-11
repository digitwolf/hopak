//! The rig of the admin tests: a real agent without kernel devices and a real coordinator, on sockets in a
//! temporary directory, and the CLI's commands against them. [`ControlCoord`] is that coordinator composed of
//! the daemon's own parts, so that a test can also serve its TCP control stream's session function on a
//! byte stream of its own: the enrolment path of a newcomer.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hopak::args::{Expiry, InitArgs, Paths, RevokeArgs, SignArgs, SpokeAddArgs};
use hopak::coord::CoordClient;
use hopak::runner::{Clock, Random, Runner, Scripted};
use hopak::{admin, status};
use hopak_coord::control::{self, ControlContext, ControlLimits, Handshakes, Nonces, Presence};
use hopak_coord::daemon::{self, Daemon};
use hopak_coord::listen::{self as coord_listen, ADMIN_MODE, AGENT_MODE, Peer, SocketSpec};
use hopak_coord::session::{SessionLimits, Socket};
use hopak_coord::{ServiceError, Snapshot, Store, StoreService};
use hopak_proto::wire::{self, envelope::Msg};
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, StateDir, listen};
use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

pub(crate) const DAY: u64 = 86_400;

/// The test's own uid, which both sockets admit in place of root's.
pub(crate) fn uid(dir: &Path) -> u32 {
    fs::metadata(dir).unwrap().uid()
}

/// A running agent.
pub(crate) struct AgentTask {
    pub(crate) stop: watch::Sender<bool>,
    pub(crate) driver: JoinHandle<Agent>,
    pub(crate) accept: JoinHandle<()>,
}

impl AgentTask {
    pub(crate) async fn start(dir: &Path) -> Self {
        Self::start_with(dir, None).await
    }

    /// An agent that reads `interfaces` as its host's interface addresses, so that it publishes local
    /// endpoints once a roster makes it the coordinator host (DESIGN.md section 13.2).
    pub(crate) async fn start_with(dir: &Path, interfaces: Option<Vec<IpAddr>>) -> Self {
        Self::start_on(dir, interfaces, Ports::default()).await
    }

    /// The agent of [`Self::start_with`] on the ports `ports`: its node record gives `ports.gw` as the port
    /// of `hpk-gw0`, which `init --endpoint` and `node set --spoke-endpoint` take when no port is given.
    pub(crate) async fn start_on(dir: &Path, interfaces: Option<Vec<IpAddr>>, ports: Ports) -> Self {
        let state = dir.join("agent-state");
        let config = AgentConfig {
            state_dir: state.clone(),
            coord_socket: dir.join("coord-agent.sock"),
            ports,
        };
        let files = tokio::task::spawn_blocking(move || AgentFiles::load(StateDir::new(state)))
            .await
            .unwrap()
            .unwrap();
        let mut agent = Agent::new(files, &config, None);
        if let Some(interfaces) = interfaces {
            agent = agent.with_interface_addresses(interfaces);
        }
        let listener = listen::bind(&dir.join("agent.sock")).unwrap();
        let (calls, inbox) = mpsc::channel(listen::CALL_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let accept = tokio::spawn(listen::serve(listener, uid(dir), calls, stop.subscribe()));
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self { stop, driver, accept }
    }

    pub(crate) async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
        self.accept.await.unwrap();
    }
}

/// A running coordinator.
pub(crate) struct CoordTask {
    pub(crate) stop: oneshot::Sender<()>,
    pub(crate) task: JoinHandle<Result<(), hopak_coord::RunError>>,
}

impl CoordTask {
    pub(crate) async fn start(dir: &Path) -> Self {
        let (admin, agent) = coord_sockets(dir);
        let daemon = Daemon {
            db: dir.join("coord.db"),
            admin,
            agent,
            limits: SessionLimits::default(),
            request_timeout: Duration::from_secs(10),
            notifier: None,
            clock: hopak_coord::Clock::system(),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(daemon::run(daemon, async move {
            drop(stopped.await);
        }));
        // The daemon binds its sockets before it serves; wait for the admin socket.
        for _ in 0..100 {
            if dir.join("admin.sock").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self { stop, task }
    }

    pub(crate) async fn stop(self) {
        let _ignored = self.stop.send(());
        self.task.await.unwrap().unwrap();
    }
}

/// The two socket specifications of a coordinator in `dir`.
fn coord_sockets(dir: &Path) -> (SocketSpec, SocketSpec) {
    let admin = SocketSpec {
        path: dir.join("admin.sock"),
        mode: ADMIN_MODE,
        group: None,
        peer: Peer::ByMode,
        socket: Socket::Admin,
        max_sessions: 4,
    };
    let agent = SocketSpec {
        path: dir.join("coord-agent.sock"),
        mode: AGENT_MODE,
        group: None,
        peer: Peer::Uid(uid(dir)),
        socket: Socket::Agent,
        max_sessions: 4,
    };
    (admin, agent)
}

/// A coordinator composed as `daemon::run` composes it, from the store, its owner task and the accept loops
/// of the two sockets, whose control context the test keeps: [`Self::serve`] runs the control stream's
/// session function on one half of a `tokio::io::duplex`, as the accept loop of the handed-over listener
/// would on a TCP stream.
pub(crate) struct ControlCoord {
    stop: watch::Sender<bool>,
    ctx: ControlContext,
    loops: Vec<JoinHandle<()>>,
    owner: JoinHandle<Result<Store, ServiceError>>,
}

impl ControlCoord {
    pub(crate) fn start(dir: &Path) -> Self {
        Self::start_with(dir, hopak_coord::Clock::system(), Nonces::system())
    }

    /// The coordinator of [`Self::start`] on the wall clock `clock` and with the server nonces `nonces`: the
    /// coordinator of a simulation, whose clock follows paused time and whose nonces come from its seed.
    pub(crate) fn start_with(dir: &Path, clock: hopak_coord::Clock, nonces: Nonces) -> Self {
        let store = Store::open(dir.join("coord.db"), clock.now()).unwrap();
        let (service, owner) = StoreService::new(store, clock, Duration::from_secs(10));
        let owner = tokio::spawn(owner.run());
        let (admin, agent) = coord_sockets(dir);
        let admin_listener = coord_listen::bind(&admin).unwrap();
        let agent_listener = coord_listen::bind(&agent).unwrap();
        let (stop, stopped) = watch::channel(false);
        let limits = SessionLimits::default();
        let loops = vec![
            tokio::spawn(coord_listen::serve(
                admin_listener,
                admin,
                service.clone(),
                stopped.clone(),
                limits,
                None,
            )),
            tokio::spawn(coord_listen::serve(
                agent_listener,
                agent,
                service.clone(),
                stopped.clone(),
                limits,
                None,
            )),
        ];
        let ctx = ControlContext {
            store: service,
            nonces,
            presence: Presence::new(),
            handshakes: Handshakes::new(),
            limits: ControlLimits::default(),
            stop: stopped,
        };
        Self {
            stop,
            ctx,
            loops,
            owner,
        }
    }

    /// A control stream from `peer`, served by `control::serve` as the coordinator serves one from its TCP
    /// listener, and the client's end of it.
    pub(crate) fn serve(&self, peer: SocketAddr) -> DuplexStream {
        let (client, server) = tokio::io::duplex(256 * 1024);
        tokio::spawn(control::serve(server, peer, self.ctx.clone()));
        client
    }

    /// The context its control streams are served with, for a caller that serves them on streams of its
    /// own: a simulated network between a newcomer and the coordinator host.
    pub(crate) fn context(&self) -> ControlContext {
        self.ctx.clone()
    }

    /// What the coordinator serves now: the state its store holds.
    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        self.ctx.store.snapshot()
    }

    pub(crate) async fn stop(self) {
        let Self {
            stop,
            ctx,
            loops,
            owner,
        } = self;
        stop.send_replace(true);
        for task in loops {
            task.await.unwrap();
        }
        drop(ctx);
        // The owner ends once every handle is gone; a control session still winding down holds one.
        let _ignored = tokio::time::timeout(Duration::from_secs(5), owner).await;
    }

    /// Stops it as [`Self::stop`] does, and waits until its store is closed, however long that takes: for
    /// a caller that opens the store again, as a restarted coordinator does. Every handle on its context
    /// must be gone, or this never returns.
    pub(crate) async fn shutdown(self) {
        let Self {
            stop,
            ctx,
            loops,
            owner,
        } = self;
        stop.send_replace(true);
        for task in loops {
            task.await.unwrap();
        }
        drop(ctx);
        drop(owner.await.unwrap().unwrap());
    }
}

pub(crate) struct Rig {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) paths: Paths,
    pub(crate) passphrase: PathBuf,
}

impl Rig {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            agent_socket: dir.path().join("agent.sock"),
            coord_socket: dir.path().join("admin.sock"),
            admin_dir: dir.path().join("admin"),
        };
        let passphrase = dir.path().join("passphrase");
        fs::write(&passphrase, "a passphrase for the test\n").unwrap();
        Self {
            dir,
            paths,
            passphrase,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn sign(&self) -> SignArgs {
        SignArgs {
            force: false,
            passphrase_file: Some(self.passphrase.clone()),
        }
    }

    pub(crate) async fn init(&self) -> String {
        let mut out = Vec::new();
        let args = InitArgs {
            name: "hub".into(),
            endpoint: "home.example.net".into(),
            software: true,
            tpm_pin: false,
            legacy_ed25519: true,
            mock_tpm_state: false,
            passphrase_file: Some(self.passphrase.clone()),
        };
        init(&self.paths, &args, &mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    }

    pub(crate) async fn spoke_add(&self, name: &str, lan: Option<&str>) -> anyhow::Result<String> {
        self.spoke_add_with(name, lan, false, &[]).await
    }

    /// `admin device add <name>`, with `--exit` and each of `dns` as a `--dns` (DESIGN.md section 9.1,
    /// decision-log row 138), on the system's clock as the binary runs it. Its report, or its error.
    pub(crate) async fn spoke_add_with(
        &self,
        name: &str,
        lan: Option<&str>,
        exit: bool,
        dns: &[Ipv4Addr],
    ) -> anyhow::Result<String> {
        let mut out = Vec::new();
        let args = SpokeAddArgs {
            name: name.into(),
            pubkey: None,
            expires: Expiry::After(180 * DAY),
            lan_endpoint: lan.map(str::to_owned),
            exit,
            dns: dns.to_vec(),
            gateway: None,
            psk_commit: None,
            sign: self.sign(),
        };
        let mut stdin = hopak::runner::Scripted::piped(Vec::new());
        admin::spoke_add_with_console(&self.paths, &args, &mut stdin, &mut out).await?;
        Ok(String::from_utf8(out).unwrap())
    }

    pub(crate) async fn status(&self) -> Value {
        status::fetch(&self.paths.agent_socket).await.unwrap()
    }

    /// The roster serial the coordinator serves, from a fresh `Hello`.
    pub(crate) async fn coordinator_serial(&self) -> u64 {
        let mut coord = CoordClient::connect(&self.paths.coord_socket).await.unwrap();
        let answer = coord
            .ask(Msg::Hello(wire::Hello {
                cap: 1,
                mesh_id: Vec::new(),
                node_id: 0,
                heads: None,
                nonce_c: Vec::new(),
            }))
            .await
            .unwrap();
        let Msg::Hello(hello) = answer else {
            panic!("a hello is answered with a hello, not {answer:?}");
        };
        hello.heads.map(|heads| heads.roster_serial).unwrap_or(0)
    }
}

/// A runner on the system's clock and random source with `console` as standard input, as the binary runs
/// the commands.
pub(crate) fn system_runner(console: &mut Scripted) -> Runner<'_> {
    Runner {
        clock: Clock::system(),
        console,
        random: Random::system(),
    }
}

/// `admin init` as the binary runs it: on the system's clock and random source, nothing on standard input.
pub(crate) async fn init(
    paths: &Paths,
    args: &InitArgs,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let mut stdin = Scripted::piped(Vec::new());
    Box::pin(admin::init(paths, args, &mut system_runner(&mut stdin), out)).await
}

/// `admin revoke` as the binary runs it: on the system's clock, nothing on standard input.
pub(crate) async fn revoke(
    paths: &Paths,
    args: &RevokeArgs,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let mut stdin = Scripted::piped(Vec::new());
    Box::pin(admin::revoke(paths, args, &mut system_runner(&mut stdin), out)).await
}

/// The value of `Key = value` in a configuration text.
pub(crate) fn line<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(key).and_then(|rest| rest.strip_prefix(" = ")))
        .unwrap_or_else(|| panic!("no {key} line in {text}"))
}

pub(crate) fn position(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} not in:\n{text}"))
}

/// The options that point the `hopak` binary at the rig's sockets and admin directory.
pub(crate) fn path_args(paths: &hopak::args::Paths) -> Vec<String> {
    vec![
        "--agent-socket".into(),
        paths.agent_socket.display().to_string(),
        "--coord-socket".into(),
        paths.coord_socket.display().to_string(),
        "--admin-dir".into(),
        paths.admin_dir.display().to_string(),
    ]
}

/// What the binary has written on the pseudo-terminal so far.
#[derive(Clone, Default)]
pub(crate) struct Screen(pub(crate) std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Screen {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// A mark: how much has been written so far.
    pub(crate) fn mark(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// What was written since `mark`.
    pub(crate) fn since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()[mark..]).into_owned()
    }

    /// Waits until `needle` is written after `mark`.
    pub(crate) async fn wait_for(&self, mark: usize, needle: &str) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        while !self.since(mark).contains(needle) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{needle:?} never came:\n{}",
                self.since(mark)
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

/// A pseudo-terminal of 140 by 40: its master side, and its terminal side.
pub(crate) fn pty() -> (std::os::fd::OwnedFd, std::fs::File) {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{Winsize, tcsetwinsize};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = std::fs::File::from(
        rustix::fs::open(name.as_c_str(), OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap(),
    );
    let size = Winsize {
        ws_row: 40,
        ws_col: 140,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    tcsetwinsize(&terminal, size).unwrap();
    (master, terminal)
}

/// Signs the agent's roster + 1 with `edit` applied, as the CLI would, and hands it to the agent. Returns
/// the mesh and the authority key.
pub(crate) async fn sign_edited(
    rig: &Rig,
    edit: impl FnOnce(&mut wire::Roster, hopak_proto::MeshId),
) -> (hopak_proto::MeshId, hopak_trust::AuthoritySecretKey) {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

    let passphrase = hopak_trust::Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    let authority = hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap();
    let mut client = hopakd::LocalClient::connect(&rig.paths.agent_socket)
        .await
        .unwrap();
    let reply = client
        .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
        .await
        .unwrap();
    let Some(Reply::State(state)) = reply.reply else {
        panic!("a state, not {reply:?}");
    };
    let mesh = hopak_proto::MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = hopak::roster::Base::verify(mesh, authority.public_key(), state.update.unwrap()).unwrap();
    let mut message = base.message().unwrap();
    edit(&mut message, mesh);
    let roster = hopak::roster::successor(base.roster(), message, hopakd::wall_now()).unwrap();
    let submit = wire::SubmitRoster {
        roster: Some(authority.sign(&roster).into_wire()),
    };
    let reply = client
        .request(&wire::LocalRequest::from(Req::SubmitRoster(submit)))
        .await
        .unwrap();
    assert!(matches!(reply.reply, Some(Reply::Ack(_))), "{reply:?}");
    (mesh, authority)
}

/// Adds the member box2 (node 5, no roles) to the rig's roster: another agent node, from which the rig's
/// agent, gossiping with nobody, never receives a Head.
pub(crate) async fn a_second_member(rig: &Rig) {
    let other = hopak_trust::IdentitySecretKey::from_bytes(&[0x0B; 32]).public_key();
    sign_edited(rig, |message, _| {
        let mut member = message.members[0].clone();
        member.node_id = 5;
        member.name = "box2".into();
        member.identity_pub = other.to_wire();
        member.roles = 0;
        member.spoke_endpoint = String::new();
        message.members.push(member);
    })
    .await;
}
