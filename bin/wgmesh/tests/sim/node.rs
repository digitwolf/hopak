//! A simulated host's agent: the real `wgmeshd` driver without kernel devices, on the run's wall clock and a
//! random stream of the run's seed, with its own state directory and `agent.sock`, its peer transports on
//! the simulated peer network (`sim/peers.rs`), the uplinks of the internet exit given in place of a default
//! route it could read, its log kept apart from every other agent's, and the watch the trace keeps on the
//! newcomer's status.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::instrument::WithSubscriber;
use wgmeshd::record::Ports;
use wgmeshd::{Agent, AgentConfig, AgentFiles, Connector, LocalCall, PeerNet, Random, StateDir, listen};

use crate::clock::SimClock;
use crate::common::uid;
use crate::peers::SimPeers;
use crate::seed::{self, Drawer};
use crate::trace::Trace;

/// What an agent runs with, kept for its restarts.
#[derive(Debug, Clone)]
pub(crate) struct Host<C: Connector> {
    /// Its directory: `agent-state`, `agent.sock`.
    pub(crate) dir: PathBuf,
    pub(crate) connector: C,
    /// Its side of the agents' peer network.
    pub(crate) peers: SimPeers,
    pub(crate) clock: SimClock,
    /// The host's interface addresses, which a coordinator host publishes as local endpoints.
    pub(crate) interfaces: Option<Vec<IpAddr>>,
    /// The coordinator's agent socket, or a stand-in in front of it.
    pub(crate) coord_socket: PathBuf,
    pub(crate) seed: u64,
    pub(crate) drawer: Drawer,
}

/// The uplink every simulated host has until a scenario moves its default route ([`Node::set_uplinks`]).
pub(crate) const UPLINK: &str = "eth0";

/// A running agent.
pub(crate) struct Node<C: Connector> {
    /// Its `agent.sock`.
    pub(crate) socket: PathBuf,
    host: Host<C>,
    incarnation: u32,
    /// The uplinks of the internet exit it is given (`Agent::with_uplinks`), which it reads only while its
    /// netmap lists an exit spoke; a restart keeps them.
    uplinks: watch::Sender<Vec<String>>,
    stop: watch::Sender<bool>,
    driver: JoinHandle<()>,
    accept: JoinHandle<()>,
    log: Log,
}

impl<C: Connector + Clone> Node<C> {
    /// The agent of `host` in its `incarnation`, from 0: its state in `dir/agent-state`, its socket at
    /// `dir/agent.sock`, its keys, nonces and jitter from the seed's stream of the drawer and incarnation,
    /// its log in a buffer of its own, its peer transports on `peers`, which it binds once it holds a
    /// netmap (`Agent::with_peer_net`). With `interfaces`, it takes them as the host's interface addresses,
    /// so that it publishes local endpoints as the coordinator host. Its uplink is [`UPLINK`].
    pub(crate) async fn start(host: Host<C>, incarnation: u32, log: Log) -> Self {
        let (uplinks, _) = watch::channel(vec![UPLINK.to_owned()]);
        Self::start_with(host, incarnation, log, uplinks).await
    }

    /// [`Self::start`], given the uplinks `uplinks` holds.
    async fn start_with(
        host: Host<C>,
        incarnation: u32,
        log: Log,
        uplinks: watch::Sender<Vec<String>>,
    ) -> Self {
        let state = host.dir.join("agent-state");
        let config = AgentConfig {
            state_dir: state.clone(),
            coord_socket: host.coord_socket.clone(),
            ports: Ports::default(),
        };
        let random = seed::random(host.seed, host.drawer, incarnation);
        let first = random.clone();
        let files = tokio::task::spawn_blocking(move || AgentFiles::load_with(StateDir::new(state), &first))
            .await
            .unwrap()
            .unwrap();
        let agent = Agent::with_peer_net(files, &config, None, host.connector.clone(), host.peers.clone());
        let socket = host.dir.join("agent.sock");
        let listener = listen::bind(&socket).unwrap();
        let (calls, inbox) = mpsc::channel(listen::CALL_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let accept = tokio::spawn(listen::serve(listener, uid(&host.dir), calls, stop.subscribe()));
        let agent = configure(agent, &host, random).with_uplinks(uplinks.subscribe());
        let driver = drive(agent, inbox, stopped, &log);
        Self {
            socket,
            host,
            incarnation,
            uplinks,
            stop,
            driver,
            accept,
            log,
        }
    }

    /// Stops it and starts it again, as a restart of the daemon would: the next incarnation, its state as
    /// it left it on disk, its uplinks as they stand.
    pub(crate) async fn restart(self) -> Self {
        let (host, incarnation, log) = (self.host.clone(), self.incarnation, self.log.clone());
        let (uplinks, _) = watch::channel(self.uplinks.borrow().clone());
        self.stop().await;
        Self::start_with(host, incarnation + 1, log, uplinks).await
    }

    /// Moves the host's default route to `names`, the uplinks the agent takes at its next build of a netmap
    /// that lists an exit spoke, within a minute; none stands for a host without a default route.
    pub(crate) fn set_uplinks(&self, names: &[&str]) {
        self.uplinks
            .send_replace(names.iter().map(|name| (*name).to_owned()).collect());
    }

    /// Its status.
    pub(crate) async fn status(&self) -> Value {
        wgmesh::status::fetch(&self.socket).await.unwrap()
    }

    /// What it logged, every incarnation.
    pub(crate) fn log(&self) -> String {
        self.log.text()
    }

    /// Stops it, and waits until it has.
    pub(crate) async fn stop(self) {
        self.stop.send_replace(true);
        self.driver.await.unwrap();
        self.accept.await.unwrap();
    }
}

/// `agent` on the run's clock and random stream, with the host's interface addresses if it has any.
fn configure<C: Connector, P: PeerNet>(agent: Agent<C, P>, host: &Host<C>, random: Random) -> Agent<C, P> {
    let agent = agent.with_wall_clock(host.clock.agent()).with_random(random);
    match host.interfaces.clone() {
        Some(interfaces) => agent.with_interface_addresses(interfaces),
        None => agent,
    }
}

/// Runs `agent`'s driver in a task of its own, which logs to `log` alone: the subscriber goes with the task.
fn drive<C: Connector, P: PeerNet>(
    agent: Agent<C, P>,
    inbox: mpsc::Receiver<LocalCall>,
    stopped: watch::Receiver<bool>,
    log: &Log,
) -> JoinHandle<()> {
    tokio::spawn(
        async move { drop(agent.run(inbox, stopped, None, None).await) }.with_subscriber(log.subscriber()),
    )
}

/// An agent's log: what its driver's task logged, at INFO and above, without times.
#[derive(Debug, Clone, Default)]
pub(crate) struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        let log = self.clone();
        tracing_subscriber::fmt()
            .with_writer(move || log.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .finish()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The watch the trace keeps on the newcomer: its status every `interval` milliseconds, each change of what
/// the join shows written to the trace. A long wait sets a longer interval, so that a simulated hour is not
/// 36 000 status requests.
pub(crate) struct Watch {
    task: JoinHandle<()>,
    interval: Arc<AtomicU64>,
}

/// How often the watch on the newcomer reads its status, unless told otherwise.
pub(crate) const WATCH_MS: u64 = 100;

impl Watch {
    /// Starts watching the agent at `socket`.
    pub(crate) fn start(socket: PathBuf, trace: Trace) -> Self {
        let interval = Arc::new(AtomicU64::new(WATCH_MS));
        let every = Arc::clone(&interval);
        let task = tokio::spawn(async move {
            let mut seen = String::new();
            loop {
                let now = match wgmesh::status::fetch(&socket).await {
                    Ok(status) => newcomer_view(&status),
                    Err(error) => format!("box2: no status: {error:#}"),
                };
                if now != seen {
                    trace.record(now.clone());
                    seen = now;
                }
                let pause = every.load(Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
        });
        Self { task, interval }
    }

    /// Reads the status every `ms` milliseconds from the next look on.
    pub(crate) fn every(&self, ms: u64) {
        self.interval.store(ms, Ordering::Relaxed);
    }

    pub(crate) fn stop(self) {
        self.task.abort();
    }
}

/// What the trace keeps of the newcomer's status: its enrolment, its stream, its roster, its peers and the
/// objects it refused.
fn newcomer_view(status: &Value) -> String {
    let enrolment = &status["enrolment"];
    let enrolment = if enrolment.is_null() {
        "no enrolment".to_owned()
    } else {
        format!(
            "enrolment {} with the {} key",
            enrolment["state"].as_str().unwrap_or("?"),
            enrolment["key_in_use"].as_str().unwrap_or("?")
        )
    };
    let stream = if status["coordinator"]["connected"] == true {
        "stream up"
    } else {
        "no stream"
    };
    let roster = status["roster"]["serial"]
        .as_u64()
        .map_or_else(|| "no roster".to_owned(), |serial| format!("roster {serial}"));
    let peers: Vec<String> = status["netmap"]["peers"]
        .as_array()
        .map(|peers| {
            peers
                .iter()
                .map(|peer| {
                    format!(
                        "node {} as {}",
                        peer["node_id"],
                        peer["kind"].as_str().unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let peers = if peers.is_empty() {
        "no peers".to_owned()
    } else {
        format!("peers {}", peers.join(", "))
    };
    let bootstrap = if status["bootstrap"].is_null() {
        ""
    } else {
        "; bootstrap"
    };
    let refused = status["refused"].as_u64().unwrap_or(0);
    format!("box2: {enrolment}; {stream}; {roster}; {peers}{bootstrap}; refused {refused}")
}
