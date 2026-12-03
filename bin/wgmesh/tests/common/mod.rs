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

use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use wgmesh::args::{Expiry, InitArgs, Paths, RevokeArgs, SignArgs, SpokeAddArgs};
use wgmesh::coord::CoordClient;
use wgmesh::runner::{Clock, Random, Runner, Scripted};
use wgmesh::{admin, status};
use wgmesh_coord::control::{self, ControlContext, ControlLimits, Handshakes, Nonces, Presence};
use wgmesh_coord::daemon::{self, Daemon};
use wgmesh_coord::listen::{self as coord_listen, ADMIN_MODE, AGENT_MODE, Peer, SocketSpec};
use wgmesh_coord::session::{SessionLimits, Socket};
use wgmesh_coord::{ServiceError, Snapshot, Store, StoreService};
use wgmesh_proto::wire::{self, envelope::Msg};
use wgmeshd::record::Ports;
use wgmeshd::{Agent, AgentConfig, AgentFiles, StateDir, listen};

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
    /// of `wgm-gw0`, which `init --endpoint` and `node set --spoke-endpoint` take when no port is given.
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
    pub(crate) task: JoinHandle<Result<(), wgmesh_coord::RunError>>,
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
            clock: wgmesh_coord::Clock::system(),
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
        let _ = self.stop.send(());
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
        Self::start_with(dir, wgmesh_coord::Clock::system(), Nonces::system())
    }

    /// The coordinator of [`Self::start`] on the wall clock `clock` and with the server nonces `nonces`: the
    /// coordinator of a simulation, whose clock follows paused time and whose nonces come from its seed.
    pub(crate) fn start_with(dir: &Path, clock: wgmesh_coord::Clock, nonces: Nonces) -> Self {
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
        let _ = tokio::time::timeout(Duration::from_secs(5), owner).await;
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
            sign: self.sign(),
        };
        admin::spoke_add(&self.paths, &args, &mut out).await?;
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
        hello.heads.map_or(0, |heads| heads.roster_serial)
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
