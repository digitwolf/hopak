//! The simulated world of a join: the hub (its coordinator, its agent and the owner's command line) and the
//! newcomer `box2` (its agent behind the simulated network, and `hopak join`), on one paused clock and one
//! seed, with the steps the scenarios take: the commands as the owner types them, restarts and faults. The
//! two agents gossip and sync with each other on the simulated peer network (`sim/peers.rs`).
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.

use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use clap::Parser;
use hopak::args::{
    AdminArgs, AdminCommand, Cli, Command, ConfirmArgs, ExitState, Expiry, InitArgs, InviteArgs, JoinArgs,
    NodeSetArgs, Paths, PrepareArgs, RevokeArgs, RoleName, SpokeAddArgs, SpokeCommand, SpokeExitArgs,
};
use hopak::runner::{Random, Runner, Scripted};
use hopak::{admin, device, enrol, join};
use hopak_proto::{JoinToken, NodeId, Roles, Ula, WgPublicKey};
use hopak_trust::InviteSeed;
use serde_json::Value;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::clock::SimClock;
use crate::common::{ControlCoord, Rig};
use crate::liar::{Liar, Withhold};
use crate::net::{HubEnd, NewcomerEnd, NoNet, SimNet, holds};
use crate::node::{Host, Log, Node, Watch};
use crate::peers::SimPeers;
use crate::seed::{self, Drawer};
use crate::trace::{Event, Output, Trace, render};

/// The wall clock when a run starts: 2030-03-17, in seconds. Every wall-clock time of a run follows from it,
/// so the trace can show them.
pub(crate) const START: u64 = 1_900_000_000;
/// The longest a step may take, in simulated time, before the test fails instead of hanging.
pub(crate) const STEP: Duration = Duration::from_secs(120);
/// The hub's address on its LAN, which its record publishes and the token names.
const HUB_LAN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The control port of a roster that names none other (DESIGN.md section 4.2).
pub(crate) const CONTROL_PORT: u16 = 8765;
/// The newcomer's name.
pub(crate) const NAME: &str = "box2";

/// How a world is built.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Options {
    /// The hub's agent and the owner's command line reach the coordinator through stand-ins that can lie
    /// ([`Liar`]).
    pub(crate) liar: bool,
    /// box2 is invited with the gateway role (DESIGN.md section 9.1, shape 2).
    pub(crate) gateway: bool,
}

/// What the token says that the test checks against: no secret.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Invited {
    pub(crate) node: NodeId,
    /// The newcomer's app address, which its streams come from.
    pub(crate) app: Ipv6Addr,
    /// The coordinator host's app address.
    pub(crate) host: Ipv6Addr,
    /// The invite's WireGuard key, which the hub's invite peer holds.
    pub(crate) invite_key: WgPublicKey,
}

impl Invited {
    pub(crate) fn of(token: &JoinToken) -> Self {
        let (mesh, node) = (token.mesh_id(), token.node_id());
        let ula = Ula::from_mesh_id(&mesh);
        let invite_key = InviteSeed::from_bytes(token.expose_invite_seed())
            .wg_key(mesh, node)
            .unwrap()
            .public_key();
        Self {
            node,
            app: ula.app(node),
            host: ula.app(token.coordinator().node_id()),
            invite_key,
        }
    }
}

/// The newcomer.
pub(crate) struct Newcomer {
    /// Its agent, while it runs.
    pub(crate) node: Option<Node<SimNet>>,
    /// Its network to the hub.
    pub(crate) net: SimNet,
    /// Its directory.
    pub(crate) dir: PathBuf,
    /// The trace's watch on its status, while it runs.
    pub(crate) watch: Option<Watch>,
    /// What its token says.
    pub(crate) invited: Invited,
}

impl Newcomer {
    /// Its agent.
    pub(crate) fn agent(&self) -> &Node<SimNet> {
        self.node.as_ref().expect("box2's agent runs")
    }

    /// Its status.
    pub(crate) async fn status(&self) -> Value {
        self.agent().status().await
    }
}

/// A simulated hub and, once invited, its newcomer.
pub(crate) struct World {
    pub(crate) seed: u64,
    pub(crate) clock: SimClock,
    pub(crate) trace: Trace,
    pub(crate) rig: Rig,
    /// The coordinator, while it runs.
    pub(crate) coord: Option<ControlCoord>,
    coord_incarnation: u32,
    pub(crate) hub: Node<NoNet>,
    pub(crate) liar: Option<Liar>,
    /// What the coordinator keeps from everyone, once told ([`Withhold::above`]); it acts only where a
    /// stand-in or the simulated network stands in front of it.
    pub(crate) withhold: Withhold,
    /// The agents' peer network.
    pub(crate) peers: SimPeers,
    /// The owner's command line draws from this one stream, command after command.
    cli: Random,
    /// How the world was built.
    options: Options,
    pub(crate) box2: Option<Newcomer>,
    _wreck: Wreck,
}

impl World {
    /// The hub of a run of `seed` after `hopak admin init`.
    pub(crate) async fn start(seed: u64, options: Options) -> Self {
        let clock = SimClock::new(START);
        let trace = Trace::new(clock.clone());
        let mut rig = Rig::new();
        trace.hide(rig.path());
        // The coordinator first, so that the agent finds the agent socket at once.
        let coord = ControlCoord::start_with(rig.path(), clock.coordinator(), seed::nonces(seed, 0));
        let upstream = rig.path().join("coord-agent.sock");
        let withhold = Withhold::default();
        let (liar, coord_socket) = if options.liar {
            let stand_in = rig.path().join("liar-agent.sock");
            let admin = rig.path().join("liar-admin.sock");
            let liar = Liar::start(
                (&stand_in, upstream),
                (&admin, rig.paths.coord_socket.clone()),
                withhold.clone(),
                trace.clone(),
            );
            rig.paths.coord_socket = admin;
            (Some(liar), stand_in)
        } else {
            (None, upstream)
        };
        let peers = SimPeers::new(&trace);
        let host = Host {
            dir: rig.path().to_owned(),
            connector: NoNet(trace.clone()),
            peers: peers.side("hub", rig.path().join("agent.sock")),
            clock: clock.clone(),
            interfaces: Some(vec![IpAddr::V4(HUB_LAN)]),
            coord_socket,
            seed,
            drawer: Drawer::Hub,
        };
        let hub = Node::start(host, 0, Log::default()).await;
        let wreck = Wreck {
            seed,
            trace: trace.clone(),
        };
        let world = Self {
            seed,
            clock,
            trace,
            rig,
            coord: Some(coord),
            coord_incarnation: 0,
            hub,
            liar,
            withhold,
            peers,
            cli: seed::random(seed, Drawer::Cli, 0),
            options,
            box2: None,
            _wreck: wreck,
        };
        let output = Output::new("init", &world.trace);
        let args = InitArgs {
            name: "hub".into(),
            endpoint: "home.example.net".into(),
            software: true,
            tpm_pin: false,
            legacy_ed25519: true,
            mock_tpm_state: false,
            passphrase_file: Some(world.rig.passphrase.clone()),
        };
        let mut out = output.clone();
        let mut stdin = Scripted::piped(Vec::new());
        let mut runner = world.runner(&mut stdin);
        within(
            "admin init",
            admin::init(&world.rig.paths, &args, &mut runner, &mut out),
        )
        .await
        .unwrap_or_else(|error| panic!("init failed: {error:#}\n{}", output.text()));
        output.exited(&Ok(()));
        world
    }

    /// The owner's runner: the run's clock and the command line's stream.
    fn runner<'a>(&self, console: &'a mut Scripted) -> Runner<'a> {
        Runner {
            clock: self.clock.cli(),
            console,
            random: self.cli.clone(),
        }
    }

    /// Starts `admin invite box2 --tag server --expires <expires>` without a terminal: it prints the token,
    /// then waits for the redemption.
    pub(crate) fn invite(&self, expires: &str) -> (Output, JoinHandle<anyhow::Result<()>>) {
        let output = Output::new("invite", &self.trace);
        let (paths, mut out) = (self.rig.paths.clone(), output.clone());
        let args = InviteArgs {
            name: NAME.into(),
            tags: vec!["server".into()],
            roles: if self.options.gateway {
                vec![RoleName(Roles::GATEWAY)]
            } else {
                Vec::new()
            },
            expires: expires.parse().unwrap(),
            sign: self.rig.sign(),
        };
        let (clock, random) = (self.clock.cli(), self.cli.clone());
        let task = tokio::task::spawn_local(async move {
            let mut stdin = Scripted::piped(Vec::new());
            let mut runner = Runner {
                clock,
                console: &mut stdin,
                random,
            };
            let result = enrol::invite(&paths, &args, &mut runner, &mut out).await;
            out.exited(&result);
            result
        });
        (output, task)
    }

    /// Runs `admin confirm box2 --fingerprint <fingerprint>` without a terminal.
    pub(crate) async fn confirm(&self, fingerprint: &str) -> (Output, anyhow::Result<()>) {
        let output = Output::new("confirm", &self.trace);
        let mut out = output.clone();
        let mut stdin = Scripted::piped(Vec::new());
        let mut runner = self.runner(&mut stdin);
        let args = ConfirmArgs {
            name: NAME.into(),
            fingerprint: Some(fingerprint.to_owned()),
            sign: self.rig.sign(),
        };
        let done = within(
            "the confirmation",
            Box::pin(enrol::confirm(&self.rig.paths, &args, &mut runner, &mut out)),
        )
        .await;
        output.exited(&done);
        (output, done)
    }

    /// Runs `admin revoke box2` without a terminal.
    pub(crate) async fn revoke(&self) -> (Output, anyhow::Result<()>) {
        self.revoke_names(&[NAME]).await
    }

    /// Runs `admin revoke <names>` without a terminal and without `--force`.
    pub(crate) async fn revoke_names(&self, names: &[&str]) -> (Output, anyhow::Result<()>) {
        let output = Output::new("revoke", &self.trace);
        let mut out = output.clone();
        let mut stdin = Scripted::piped(Vec::new());
        let mut runner = self.runner(&mut stdin);
        let args = RevokeArgs {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            prune_policy: false,
            sign: self.rig.sign(),
        };
        let done = within(
            "the revocation",
            Box::pin(admin::revoke(&self.rig.paths, &args, &mut runner, &mut out)),
        )
        .await;
        output.exited(&done);
        (output, done)
    }

    /// Runs `admin spoke add <name> --expires never` without `--force`, as the binary runs it: on the
    /// system's clock and random source, since the command takes no runner (decision-log row 119). Its
    /// output holds the spoke's keys, which the operating system drew, and its roster the system's time, so
    /// only the lines of its steps (`signed:`, `agent:`, `coordinator:`, `peers:`) go to the trace, which a
    /// seed must repeat, as the command writes them, and its exit. Never lapsing, the entry does not depend
    /// on that time. While it runs, the peer network holds every datagram to box2 ([`SimPeers::hold`]):
    /// the hub's agent writes the preshared key on a blocking thread, and beside that write a sync that its
    /// `Head` started would race the coordinator to box2. The whole output, for the test's assertions.
    pub(crate) async fn spoke_add(&self, name: &str) -> (String, anyhow::Result<()>) {
        self.spoke_add_with(name, false, &[]).await
    }

    /// [`Self::spoke_add`] with `--exit` when `exit` holds and each of `dns` as a `--dns` (DESIGN.md section
    /// 9.1, decision-log row 138): the device's configuration routes everything into the tunnel.
    pub(crate) async fn spoke_add_with(
        &self,
        name: &str,
        exit: bool,
        dns: &[Ipv4Addr],
    ) -> (String, anyhow::Result<()>) {
        let output = Output::new("spoke add", &self.trace);
        let mut out = Steps {
            output: output.clone(),
            text: Vec::new(),
            partial: Vec::new(),
        };
        let args = SpokeAddArgs {
            name: name.to_owned(),
            pubkey: None,
            expires: Expiry::Never,
            lan_endpoint: None,
            exit,
            dns: dns.to_vec(),
            gateway: None,
            psk_commit: None,
            sign: self.rig.sign(),
        };
        let held = self.box2.as_ref().map(|box2| box2.invited.app);
        if let Some(app) = held {
            self.peers.hold(app);
        }
        let mut stdin = Scripted::piped(Vec::new());
        let done = within(
            "the spoke add",
            Box::pin(hopak::admin::spoke_add_with_console(
                &self.rig.paths,
                &args,
                &mut stdin,
                &mut out,
            )),
        )
        .await;
        output.exited(&done);
        if held.is_some() {
            self.peers.release().await;
        }
        (String::from_utf8(out.text).unwrap(), done)
    }

    /// Runs `admin device exit <name> on --dns <dns>…`, or `off` without `on`, on the run's clock and
    /// without `--force` (DESIGN.md section 9.1, decision-log row 138). Its output holds no key, so all of it
    /// goes to the trace. Like [`Self::spoke_add`] and [`Self::node_set`], it holds datagrams to box2 while
    /// it runs so the hub's gossip `Head` cannot race the coordinator across the blocking cache write.
    pub(crate) async fn device_exit(
        &self,
        name: &str,
        on: bool,
        dns: &[Ipv4Addr],
    ) -> (Output, anyhow::Result<()>) {
        let output = Output::new("device exit", &self.trace);
        let mut out = output.clone();
        let mut stdin = Scripted::piped(Vec::new());
        let mut runner = self.runner(&mut stdin);
        let args = SpokeExitArgs {
            name: name.to_owned(),
            state: if on { ExitState::On } else { ExitState::Off },
            dns: dns.to_vec(),
            sign: self.rig.sign(),
        };
        let held = self.box2.as_ref().map(|box2| box2.invited.app);
        if let Some(app) = held {
            self.peers.hold(app);
        }
        let done = within(
            "the internet exit",
            Box::pin(admin::spoke_exit(&self.rig.paths, &args, &mut runner, &mut out)),
        )
        .await;
        output.exited(&done);
        if held.is_some() {
            self.peers.release().await;
        }
        (output, done)
    }

    /// Runs `admin node set <name> --device-endpoint <endpoint>` on the run's clock and without `--force`
    /// (DESIGN.md section 4.6). Its output holds no key, so all of it goes to the trace. Like
    /// [`Self::spoke_add`], it holds the datagrams to box2 while it runs: both agents write their cache on a
    /// blocking thread as they take the roster, and beside those writes whether box2 takes it from the hub's
    /// `Head` and a sync or from the coordinator would follow real time (a loop of the split scenario showed
    /// both).
    pub(crate) async fn node_set(&self, name: &str, endpoint: &str) -> (Output, anyhow::Result<()>) {
        let output = Output::new("node set", &self.trace);
        let mut out = output.clone();
        let mut stdin = Scripted::piped(Vec::new());
        let mut runner = self.runner(&mut stdin);
        let args = NodeSetArgs {
            name: name.to_owned(),
            spoke_endpoint: Some(endpoint.to_owned()),
            add_roles: Vec::new(),
            rm_roles: Vec::new(),
            add_tags: Vec::new(),
            rm_tags: Vec::new(),
            static_endpoints: Vec::new(),
            clear_static_endpoints: false,
            allow_exits: Vec::new(),
            clear_allowed_exits: false,
            sign: self.rig.sign(),
        };
        let held = self.box2.as_ref().map(|box2| box2.invited.app);
        if let Some(app) = held {
            self.peers.hold(app);
        }
        let done = within(
            "the node set",
            Box::pin(admin::node_set(&self.rig.paths, &args, &mut runner, &mut out)),
        )
        .await;
        output.exited(&done);
        if held.is_some() {
            self.peers.release().await;
        }
        (output, done)
    }

    /// Starts `hopak device prepare <name> --lan-endpoint 192.0.2.2` on box2 (DESIGN.md section 9.1, shape
    /// 2), on the run's clock, with its keys from box2's stream `100 + which` of the seed, and never
    /// interrupted. The lines of its steps and the command it prints go to the trace as written; its whole
    /// output, which holds the device's keys and QR codes, stays with the test ([`Shown::text`]).
    pub(crate) fn prepare(&self, name: &str, which: u32) -> (Shown, JoinHandle<anyhow::Result<()>>) {
        let box2 = self.box2();
        let shown = Shown::new(Output::new("prepare", &self.trace));
        let paths = Paths {
            agent_socket: box2.agent().socket.clone(),
            coord_socket: box2.dir.join("admin.sock"),
            admin_dir: box2.dir.join("admin"),
        };
        let args = PrepareArgs {
            name: name.to_owned(),
            pubkey: None,
            lan_endpoint: Some("192.0.2.2".into()),
            exit: false,
            dns: Vec::new(),
        };
        let (clock, random) = (
            self.clock.cli(),
            seed::random(self.seed, Drawer::Box2, 100 + which),
        );
        let mut out = shown.clone();
        let task = tokio::task::spawn_local(async move {
            let mut stdin = Scripted::piped(Vec::new());
            let mut runner = Runner {
                clock,
                console: &mut stdin,
                random,
            };
            let result = device::prepare(&paths, &args, &mut runner, std::future::pending(), &mut out).await;
            out.output.exited(&result);
            result
        });
        (shown, task)
    }

    /// Runs on the hub the line `hopak device prepare` printed, parsed by the command line's own parser,
    /// with `--expires never` added (the entry must not lapse by the system's clock, on which the command
    /// signs) and the rig's passphrase file, without `--force`. Like [`Self::spoke_add`], it holds the
    /// datagrams to box2 while it runs, and only the lines of its steps go to the trace. Its whole output.
    pub(crate) async fn run_line(&self, line: &str) -> (String, anyhow::Result<()>) {
        let words: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(words.get(..2), Some(&["sudo", "hopak"][..]), "{line}");
        let cli = Cli::try_parse_from(
            ["hopak"]
                .into_iter()
                .chain(words[2..].iter().copied())
                .chain(["--expires", "never"]),
        )
        .unwrap();
        let Command::Admin(AdminArgs {
            command: Some(AdminCommand::Spoke(SpokeCommand::Add(mut args))),
        }) = cli.command
        else {
            panic!("a device add: {line}");
        };
        args.sign = self.rig.sign();
        let output = Output::new("device add", &self.trace);
        let mut out = Steps {
            output: output.clone(),
            text: Vec::new(),
            partial: Vec::new(),
        };
        let held = self.box2.as_ref().map(|box2| box2.invited.app);
        if let Some(app) = held {
            self.peers.hold(app);
        }
        let mut stdin = Scripted::piped(Vec::new());
        let done = within(
            "the device add",
            Box::pin(hopak::admin::spoke_add_with_console(
                &self.rig.paths,
                &args,
                &mut stdin,
                &mut out,
            )),
        )
        .await;
        output.exited(&done);
        if held.is_some() {
            self.peers.release().await;
        }
        (String::from_utf8(out.text).unwrap(), done)
    }

    /// Starts box2's agent on the simulated network to the hub, with the trace's watch on it.
    pub(crate) async fn newcomer(&mut self, token: &JoinToken) {
        let invited = Invited::of(token);
        let dir = self.rig.path().join("box2");
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let context = self.coord.as_ref().map(ControlCoord::context);
        let hub = self.hub.status().await;
        let hub = HubEnd {
            socket: self.hub.socket.clone(),
            key: hub["node"]["mesh_key"].as_str().unwrap().parse().unwrap(),
            endpoint: self.hub_endpoint().await,
            host: invited.host,
        };
        let end = NewcomerEnd {
            socket: dir.join("agent.sock"),
            node: invited.node,
            invite_key: invited.invite_key,
        };
        let jitter = seed::random(self.seed, Drawer::Wg, 0);
        let net = SimNet::new(hub, end, context, (jitter, self.withhold.clone()), &self.trace);
        self.peers.attach(&net);
        let host = Host {
            dir: dir.clone(),
            connector: net.clone(),
            peers: self.peers.side(NAME, dir.join("agent.sock")),
            clock: self.clock.clone(),
            interfaces: None,
            coord_socket: dir.join("coord-agent.sock"),
            seed: self.seed,
            drawer: Drawer::Box2,
        };
        let node = Node::start(host, 0, Log::default()).await;
        let watch = Watch::start(node.socket.clone(), self.trace.clone());
        self.box2 = Some(Newcomer {
            node: Some(node),
            net,
            dir,
            watch: Some(watch),
            invited,
        });
    }

    /// The newcomer.
    pub(crate) fn box2(&self) -> &Newcomer {
        self.box2.as_ref().expect("box2 was invited")
    }

    /// Starts `hopak join --token-file <file>` on box2 with `token` in a file that only its owner reads,
    /// inside the test's directory; once join printed the fingerprint, the agent holds the token and the
    /// file goes. The fingerprint join printed, the command's output, which the trace names `label`, and
    /// the task.
    pub(crate) async fn join(
        &self,
        token: &Zeroizing<String>,
        label: &'static str,
    ) -> (String, Output, JoinHandle<anyhow::Result<()>>) {
        let box2 = self.box2();
        let file = box2.dir.join("token");
        write_secret(&file, token.as_bytes());
        let output = Output::new(label, &self.trace);
        let mut out = output.clone();
        let paths = Paths {
            agent_socket: box2.agent().socket.clone(),
            coord_socket: box2.dir.join("admin.sock"),
            admin_dir: box2.dir.join("admin"),
        };
        let args = JoinArgs {
            token_file: Some(file.clone()),
            no_wait: false,
        };
        // join reads no random byte; it gets a stream of its own all the same.
        let (clock, random) = (self.clock.cli(), seed::random(self.seed, Drawer::Box2, 99));
        let task = tokio::task::spawn_local(async move {
            let mut stdin = Scripted::piped(Vec::new());
            let mut runner = Runner {
                clock,
                console: &mut stdin,
                random,
            };
            let result = join::join(&paths, &args, &mut runner, &mut out).await;
            out.exited(&result);
            result
        });
        let shown = within("join's fingerprint", output.line("enrolment fingerprint: ")).await;
        std::fs::remove_file(&file).unwrap();
        let fingerprint = shown.strip_prefix("enrolment fingerprint: ").unwrap().to_owned();
        (fingerprint, output, task)
    }

    /// The hub's `hpk0` endpoint on its LAN, from the hub's address and the port its agent shows: where the
    /// newcomer's bootstrap peer must point, as the token's first introducer endpoint that is an address.
    pub(crate) async fn hub_endpoint(&self) -> SocketAddr {
        let port = self.hub.status().await["node"]["mesh_port"].as_u64().unwrap();
        SocketAddr::new(IpAddr::V4(HUB_LAN), u16::try_from(port).unwrap())
    }

    /// Stops the coordinator: its sessions end, its sockets close, its store is closed, and the hub's agent
    /// sees its stream to it end. The newcomer's connections are refused until it starts again and the
    /// hub's agent has connected to it.
    pub(crate) async fn stop_coordinator(&mut self) {
        if let Some(box2) = &self.box2 {
            box2.net.coordinator_stopped();
        }
        let coord = self.coord.take().expect("the coordinator runs");
        within("the coordinator's stop", coord.shutdown()).await;
        self.trace.record("coord: stopped");
        // So that the hub's stream to the coordinator that went cannot pass for one to the next.
        within("the hub's agent without a coordinator", async {
            while self.hub.status().await["coordinator"]["connected"] == true {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Starts the coordinator again on its store, with nonces of its next incarnation. It holds no control
    /// listener until the hub's agent, after its back-off, connects to it again (decision-log row 104).
    pub(crate) fn start_coordinator(&mut self) {
        self.coord_incarnation += 1;
        let nonces = seed::nonces(self.seed, self.coord_incarnation);
        let coord = ControlCoord::start_with(self.rig.path(), self.clock.coordinator(), nonces);
        if let Some(box2) = &self.box2 {
            box2.net
                .coordinator_started(coord.context(), self.clock.now().as_secs());
        }
        self.coord = Some(coord);
        self.trace.record("coord: started again");
    }

    /// Stops box2's agent and starts it again on its state directory, as a restart of the daemon would.
    pub(crate) async fn restart_box2(&mut self) {
        let trace = self.trace.clone();
        let box2 = self.box2.as_mut().expect("box2 was invited");
        if let Some(watch) = box2.watch.take() {
            watch.stop();
        }
        let node = box2.node.take().expect("box2's agent runs");
        trace.record("box2: the agent restarts");
        let node = node.restart().await;
        box2.watch = Some(Watch::start(node.socket.clone(), trace));
        box2.node = Some(node);
    }

    /// Sets how often the trace's watch reads box2's status.
    pub(crate) fn watch_every(&self, ms: u64) {
        if let Some(watch) = self.box2.as_ref().and_then(|box2| box2.watch.as_ref()) {
            watch.every(ms);
        }
    }

    /// The serial of the roster the hub's agent holds.
    pub(crate) async fn hub_serial(&self) -> u64 {
        self.hub.status().await["roster"]["serial"].as_u64().unwrap()
    }

    /// The serial of the roster the coordinator's store holds.
    pub(crate) fn coordinator_serial(&self) -> u64 {
        let snapshot = self.coord.as_ref().expect("the coordinator runs").snapshot();
        snapshot
            .state()
            .and_then(hopak_trust::TrustState::serial)
            .map(hopak_proto::Serial::get)
            .unwrap_or(0)
    }

    /// Ends the run: no file of either host holds the token, the hub never tried to open a control stream,
    /// box2 opened every stream through a route of its `hpk0` under the key it held, and everything stops.
    /// The trace as it stood before the shutdown.
    pub(crate) async fn finish(mut self, token: &Zeroizing<String>) -> Vec<Event> {
        let encoded = token.strip_prefix("hpk1.").unwrap();
        assert_eq!(
            files_holding(self.rig.path(), encoded.as_bytes()),
            Vec::<PathBuf>::new()
        );
        // The trace ends here: what the shutdown makes the relays and the watch see is no part of the run.
        let events = self.trace.events();
        assert!(
            !events.iter().any(|event| event.what.starts_with("net: the hub")),
            "{}",
            render(&events)
        );
        // A real agent waits until hpk0 holds the attempt's key (`control_ready`); one without devices does
        // not, so the test holds it to that.
        if let Some(box2) = &self.box2 {
            let attempts = box2.net.attempts();
            let astray: Vec<_> = attempts
                .iter()
                .filter(|attempt| attempt.held != Some(attempt.key))
                .collect();
            assert!(astray.is_empty(), "{astray:?}\n{}", render(&events));
        }
        if let Some(mut box2) = self.box2.take() {
            if let Some(watch) = box2.watch.take() {
                watch.stop();
            }
            if let Some(node) = box2.node.take() {
                node.stop().await;
            }
        }
        self.hub.stop().await;
        if let Some(liar) = self.liar.take() {
            liar.stop();
        }
        if let Some(coord) = self.coord.take() {
            coord.stop().await;
        }
        events
    }
}

/// What a command writes, kept whole for the test, and of which only the lines of its steps reach `output`,
/// each as it is written.
struct Steps {
    output: Output,
    text: Vec<u8>,
    partial: Vec<u8>,
}

impl Write for Steps {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.text.extend_from_slice(bytes);
        self.partial.extend_from_slice(bytes);
        while let Some(end) = self.partial.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let step = ["signed:", "agent:", "coordinator:", "peers:"]
                .iter()
                .any(|step| line.starts_with(step.as_bytes()));
            if step {
                self.output.write_all(&line)?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What `device prepare` writes: kept whole for the test, which reads it while the command waits, and of
/// which the lines of its steps and the command it prints reach `output`, each as it is written. The rest
/// holds the device's keys and QR codes, which another seed changes in every character.
#[derive(Clone)]
pub(crate) struct Shown {
    pub(crate) output: Output,
    text: Rc<RefCell<Vec<u8>>>,
    partial: Rc<RefCell<Vec<u8>>>,
}

impl Shown {
    fn new(output: Output) -> Self {
        Self {
            output,
            text: Rc::default(),
            partial: Rc::default(),
        }
    }

    /// Everything written so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.text.borrow().clone()).unwrap()
    }
}

impl Write for Shown {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.text.borrow_mut().extend_from_slice(bytes);
        let mut partial = self.partial.borrow_mut();
        partial.extend_from_slice(bytes);
        while let Some(end) = partial.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = partial.drain(..=end).collect();
            let step = ["prepared:", "agent:", "Waiting", "  sudo hopak"]
                .iter()
                .any(|step| line.starts_with(step.as_bytes()));
            if step {
                self.output.write_all(&line)?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Leaves the trace of a run that fails where the runs write theirs, if they do:
/// `<test>-failed-<seed>.txt`.
struct Wreck {
    seed: u64,
    trace: Trace,
}

impl Drop for Wreck {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        if let Ok(dir) = std::env::var("HOPAK_SIM_TRACE") {
            let test = std::thread::current().name().unwrap_or("sim").to_owned();
            let path = Path::new(&dir).join(format!("{test}-failed-{:x}.txt", self.seed));
            drop(std::fs::write(path, render(&self.trace.events())));
        }
    }
}

/// The peers of the netmap in `status` that stand for `node`.
pub(crate) fn peers_of(status: &Value, node: NodeId) -> Vec<&Value> {
    let node = u64::from(u16::from(node));
    status["netmap"]["peers"]
        .as_array()
        .map(|peers| {
            peers
                .iter()
                .filter(|peer| peer["node_id"].as_u64() == Some(node))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a peer's allowed addresses hold `address`.
pub(crate) fn holds_address(peer: &Value, address: Ipv6Addr) -> bool {
    peer["allowed_ips"]
        .as_array()
        .is_some_and(|allowed| allowed.iter().any(|ips| holds(ips, address)))
}

/// `future`, which must end within [`STEP`] of simulated time.
pub(crate) async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    within_for(what, STEP, future).await
}

/// `future`, which must end within `limit` of simulated time.
pub(crate) async fn within_for<T>(what: &str, limit: Duration, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(limit, future)
        .await
        .unwrap_or_else(|_| panic!("{what}: not within {} s of simulated time", limit.as_secs()))
}

/// Writes `bytes` to a new file that only its owner reads.
fn write_secret(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// Every file under `dir` that holds `needle`.
pub(crate) fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_holding(&path, needle));
        } else if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(needle.len()).any(|window| window == needle)
        {
            found.push(path);
        }
    }
    found
}
