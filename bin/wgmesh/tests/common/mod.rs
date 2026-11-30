//! The rig of the admin tests: a real agent without kernel devices and a real coordinator, on sockets in a
//! temporary directory, and the CLI's commands against them.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use wgmesh::args::{Expiry, InitArgs, Paths, SignArgs, SpokeAddArgs};
use wgmesh::coord::CoordClient;
use wgmesh::{admin, status};
use wgmesh_coord::daemon::{self, Daemon};
use wgmesh_coord::listen::{ADMIN_MODE, AGENT_MODE, Peer, SocketSpec};
use wgmesh_coord::session::{SessionLimits, Socket};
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
        let state = dir.join("agent-state");
        let config = AgentConfig {
            state_dir: state.clone(),
            coord_socket: dir.join("coord-agent.sock"),
            ports: Ports::default(),
        };
        let files = tokio::task::spawn_blocking(move || AgentFiles::load(StateDir::new(state)))
            .await
            .unwrap()
            .unwrap();
        let agent = Agent::new(files, &config, None);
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
        let daemon = Daemon {
            db: dir.join("coord.db"),
            admin: SocketSpec {
                path: dir.join("admin.sock"),
                mode: ADMIN_MODE,
                group: None,
                peer: Peer::ByMode,
                socket: Socket::Admin,
                max_sessions: 4,
            },
            agent: SocketSpec {
                path: dir.join("coord-agent.sock"),
                mode: AGENT_MODE,
                group: None,
                peer: Peer::Uid(uid(dir)),
                socket: Socket::Agent,
                max_sessions: 4,
            },
            limits: SessionLimits::default(),
            request_timeout: Duration::from_secs(10),
            notifier: None,
            clock: wgmesh_coord::system_clock,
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
        admin::init(&self.paths, &args, &mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    }

    pub(crate) async fn spoke_add(&self, name: &str, lan: Option<&str>) -> anyhow::Result<String> {
        let mut out = Vec::new();
        let args = SpokeAddArgs {
            name: name.into(),
            pubkey: None,
            expires: Expiry::After(180 * DAY),
            lan_endpoint: lan.map(str::to_owned),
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
