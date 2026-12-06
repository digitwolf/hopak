//! The split flow of a device whose gateway is another member than the authority machine (DESIGN.md
//! section 9.1, shape 2; decision-log rows 160 to 163): `hopak device prepare` against a second real agent,
//! `box2`, a gateway that holds no authority key, and `hopak admin device add --gateway` against the hub's
//! real agent and coordinator, with the command line that `prepare` printed parsed by the real parser.
//! Neither agent drives devices, and box2 dials nothing: the rosters the hub signs reach it by hand, as its
//! sync would bring them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test"
)]

mod common;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use common::{AgentTask, CoordTask, Rig};
use hopak::args::{AdminCommand, Cli, Command, Expiry, Paths, PrepareArgs, SpokeAddArgs, SpokeCommand};
use hopak::runner::{Clock, Random, Runner, Scripted};
use hopak::{admin, device};
use hopak_proto::wire::{self, envelope::Msg, local_reply::Reply, local_request::Req};
use hopak_proto::{NodeId, Roles, WgPublicKey};
use hopak_trust::{IdentitySecretKey, WgSecretKey};
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, Connector, ControlTarget, LocalClient, StateDir, listen};
use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// box2's node id.
const BOX2: u32 = 2;
/// Where box2's devices reach it: an address of the documentation range.
const BOX2_ENDPOINT: &str = "192.0.2.2:51820";

/// A connector that opens nothing: box2's control streams are refused, so the test needs no network.
struct Refuse;

impl Connector for Refuse {
    type Stream = DuplexStream;

    fn connect(
        &self,
        _target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        std::future::ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
    }
}

/// box2: a real agent without devices, on sockets of its own.
struct Box2 {
    dir: PathBuf,
    paths: Paths,
    stop: watch::Sender<bool>,
    driver: JoinHandle<Agent<Refuse>>,
    accept: JoinHandle<()>,
}

impl Box2 {
    async fn start(dir: &Path) -> Self {
        std::fs::create_dir(dir).unwrap();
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
        let agent = Agent::with_connector(files, &config, None, Refuse);
        let listener = listen::bind(&dir.join("agent.sock")).unwrap();
        let (calls, inbox) = mpsc::channel(listen::CALL_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let accept = tokio::spawn(listen::serve(listener, common::uid(dir), calls, stop.subscribe()));
        let driver = tokio::spawn(agent.run(inbox, stopped, None, None));
        Self {
            dir: dir.to_owned(),
            paths: Paths {
                agent_socket: dir.join("agent.sock"),
                coord_socket: dir.join("admin.sock"),
                admin_dir: dir.join("admin"),
            },
            stop,
            driver,
            accept,
        }
    }

    async fn request(&self, request: Req) -> Option<Reply> {
        let mut client = LocalClient::connect(&self.paths.agent_socket).await.unwrap();
        client
            .request(&wire::LocalRequest::from(request))
            .await
            .unwrap()
            .reply
    }

    async fn status(&self) -> Value {
        hopak::status::fetch(&self.paths.agent_socket).await.unwrap()
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        drop(self.driver.await.unwrap());
        self.accept.await.unwrap();
    }
}

/// The hub, its coordinator and box2, a member with the gateway role whose agent holds the hub's rosters.
struct World {
    rig: Rig,
    coord: CoordTask,
    hub: AgentTask,
    box2: Box2,
}

impl World {
    /// The mesh after `admin init`, with box2 as member 2: the gateway role and an address for devices when
    /// `gateway` holds. Its record, of this version's capability, reached the hub through the coordinator.
    async fn start(gateway: bool) -> Self {
        let rig = Rig::new();
        let coord = CoordTask::start(rig.path()).await;
        let hub = AgentTask::start(rig.path()).await;
        rig.init().await;
        let box2 = Box2::start(&rig.path().join("box2")).await;
        let status = rig.status().await;
        let mesh = hopakd::text::parse_hex(status["node"]["mesh_id"].as_str().unwrap()).unwrap();
        let authority = hopak::authority::AdminDir::new(&rig.paths.admin_dir)
            .public_key()
            .unwrap()
            .unwrap();
        let init = wire::LocalInit {
            mesh_id: mesh,
            node_id: BOX2,
            authority_pub: authority.to_wire(),
        };
        let Some(Reply::InitDone(done)) = box2.request(Req::Init(init)).await else {
            panic!("box2 takes its anchor");
        };
        common::sign_edited(&rig, |message, _| {
            message.members.push(wire::Member {
                node_id: BOX2,
                name: "box2".into(),
                identity_pub: done.identity_pub.clone(),
                roles: if gateway { Roles::GATEWAY.bits() } else { 0 },
                spoke_endpoint: if gateway {
                    BOX2_ENDPOINT.into()
                } else {
                    String::new()
                },
                ..wire::Member::default()
            });
        })
        .await;
        let world = Self {
            rig,
            coord,
            hub,
            box2,
        };
        world.coordinator_at(2).await;
        world.publish(done.record.unwrap(), BOX2).await;
        world.forward().await;
        world
    }

    /// Waits until the coordinator holds roster `serial`, which the hub's agent hands it.
    async fn coordinator_at(&self, serial: u64) {
        for _ in 0..250 {
            if self.rig.coordinator_serial().await >= serial {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the coordinator never held roster {serial}");
    }

    /// Publishes `record` of `node` to the coordinator, as that node's agent would, and waits until the hub's
    /// agent holds it.
    async fn publish(&self, record: wire::Signed, node: u32) {
        let mut coord = hopak::coord::CoordClient::connect(&self.rig.paths.coord_socket)
            .await
            .unwrap();
        let answer = coord
            .ask(Msg::PublishRecord(wire::PublishRecord { record: Some(record) }))
            .await
            .unwrap();
        assert!(matches!(answer, Msg::Ack(_)), "{answer:?}");
        for _ in 0..250 {
            if holds_record(&self.hub_state().await, node) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the hub's agent never held the record of node {node}");
    }

    /// The hub's agent's signed state.
    async fn hub_state(&self) -> wire::Update {
        let mut client = LocalClient::connect(&self.rig.paths.agent_socket).await.unwrap();
        let reply = client
            .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
            .await
            .unwrap();
        let Some(Reply::State(state)) = reply.reply else {
            panic!("a state, not {reply:?}");
        };
        state.update.unwrap()
    }

    /// Hands box2 every roster of the hub's agent above box2's, in order, as box2's sync would.
    async fn forward(&self) {
        let held = self.box2.status().await["roster"]["serial"].as_u64().unwrap_or(0);
        for signed in self.hub_state().await.roster_path {
            let roster: wire::Roster = hopak_proto::signed::decode_payload(&signed.payload).unwrap();
            if roster.serial <= held {
                continue;
            }
            let reply = self
                .box2
                .request(Req::SubmitRoster(wire::SubmitRoster { roster: Some(signed) }))
                .await;
            assert!(matches!(reply, Some(Reply::Ack(_))), "{reply:?}");
        }
    }

    /// `admin device add` as the line `prepare` printed says, parsed by the command line's own parser, with
    /// the rig's paths, its passphrase file and `--force`: box2's agent sends no `Head` here, so the
    /// stale-base check would want it (the simulation runs the line without it).
    async fn hub_runs(&self, line: &str) -> anyhow::Result<String> {
        let words: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(words[..2], ["sudo", "hopak"], "{line}");
        let cli = Cli::try_parse_from(
            std::iter::once("hopak".to_owned())
                .chain(common::path_args(&self.rig.paths))
                .chain(words[2..].iter().map(|word| (*word).to_owned())),
        )
        .unwrap();
        let Command::Admin(hopak::args::AdminArgs {
            command: Some(AdminCommand::Spoke(SpokeCommand::Add(mut add))),
        }) = cli.command
        else {
            panic!("a device add: {line}");
        };
        add.sign = self.rig.sign();
        add.sign.force = true;
        let mut out = Vec::new();
        admin::spoke_add(&self.rig.paths, &add, &mut out).await?;
        Ok(String::from_utf8(out).unwrap())
    }

    async fn stop(self) {
        self.box2.stop().await;
        self.hub.stop().await;
        self.coord.stop().await;
    }
}

/// Whether `update` holds a record of node `node`.
fn holds_record(update: &wire::Update, node: u32) -> bool {
    update.records.iter().any(|signed| {
        let record: wire::NodeRecord = hopak_proto::signed::decode_payload(&signed.payload).unwrap();
        record.node_id == node
    })
}

/// A writer that the test reads while the command writes.
#[derive(Clone, Default)]
struct Screen(Arc<Mutex<Vec<u8>>>);

impl Screen {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// The first line that starts with `prefix` once written.
    async fn line(&self, prefix: &str) -> String {
        for _ in 0..500 {
            if let Some(line) = self.text().lines().find(|line| line.starts_with(prefix)) {
                return line.to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no line {prefix:?} in:\n{}", self.text());
    }
}

impl Write for Screen {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_err| io::Error::other("screen mutex poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `device prepare <name>` on box2, with its keys from the system's source, until `cancel` ends.
async fn prepare(
    box2: &Box2,
    args: &PrepareArgs,
    cancel: impl Future<Output = ()>,
    screen: &Screen,
) -> anyhow::Result<()> {
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut out = screen.clone();
    device::prepare(&box2.paths, args, &mut runner, cancel, &mut out).await
}

fn prepare_args(name: &str) -> PrepareArgs {
    PrepareArgs {
        name: name.into(),
        pubkey: None,
        lan_endpoint: Some("192.0.2.2".into()),
        exit: false,
        dns: Vec::new(),
    }
}

/// Every file under `dir`, but those under `except`, that holds `needle`.
fn files_holding(dir: &Path, needle: &[u8], except: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.starts_with(except) {
            continue;
        }
        if path.is_dir() {
            found.extend(files_holding(&path, needle, except));
        } else if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(needle.len()).any(|window| window == needle)
        {
            found.push(path);
        }
    }
    found
}

/// The entry of `status`'s `spokes` named `name`.
fn spoke<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["spokes"]
        .as_array()
        .and_then(|spokes| spokes.iter().find(|spoke| spoke["name"] == name))
        .unwrap_or_else(|| panic!("no device {name:?} in {}", status["spokes"]))
}

/// The happy path: prepare on box2, the printed line on the hub, the roster on box2; box2's agent keeps the
/// preshared key and installs the device, the waiting command prints both configurations, and neither the
/// hub's agent, its admin directory nor the coordinator's store ever holds the preshared key.
#[tokio::test(flavor = "current_thread")]
async fn a_device_prepared_on_box2_is_signed_on_the_hub_and_installed_on_box2_alone() {
    let world = World::start(true).await;
    let screen = Screen::default();
    let args = prepare_args("phone-b2");
    let hub_side = async {
        let line = screen.line("  sudo hopak admin device add ").await;
        // While it waits, box2's status shows the device, and no preshared key.
        let status = world.box2.status().await;
        let prepared = status["prepared"].as_array().unwrap();
        assert_eq!(prepared.len(), 1, "{status}");
        assert_eq!(prepared[0]["name"], "phone-b2");
        assert_eq!(prepared[0]["state"], "waiting");
        assert!(prepared[0]["expires_in_s"].as_u64().unwrap() > 800, "{status}");
        let report = world.hub_runs(&line).await.unwrap();
        world.forward().await;
        (line, report)
    };
    let (prepared, (line, report)) = tokio::join!(
        prepare(&world.box2, &args, std::future::pending(), &screen),
        hub_side
    );
    let text = screen.text();
    prepared.unwrap_or_else(|error| panic!("prepare failed: {error:#}\n{text}"));

    // The hub signed roster 3 with the device as node 3, gateway box2, and handed no preshared key.
    for wanted in [
        "signed: roster 3",
        "agent: holds roster 3",
        "agent: the preshared key stays on \"box2\", whose agent installs the device once it holds roster 3",
        "device \"phone-b2\": node 3,",
        "connects through box2",
        "On box2, hopak device prepare shows the QR code once its agent holds roster 3",
    ] {
        assert!(report.contains(wanted), "{wanted:?} not in:\n{report}");
    }
    assert!(!report.contains("PresharedKey"), "{report}");
    // box2's command: the key, the commitment, the line, then the two configurations from roster 3.
    let key = line
        .split_whitespace()
        .skip_while(|word| *word != "--pubkey")
        .nth(1)
        .unwrap();
    assert!(text.contains(&format!("public key: {key}\n")), "{text}");
    for wanted in [
        "prepared: device \"phone-b2\" on box2 (this computer)",
        "agent: installed device \"phone-b2\" (node 3) from roster 3; its preshared key stays here",
        "connects through box2",
        "Configuration, shown once:",
        "Configuration for the home network, shown once:",
        "Endpoint = 192.0.2.2:51820",
        "Endpoint = 192.0.2.2:51820\n",
    ] {
        assert!(text.contains(wanted), "{wanted:?} not in:\n{text}");
    }
    let private = common::line(&text, "PrivateKey");
    assert_eq!(
        WgSecretKey::try_from(WgPublicKey::from_str(private).unwrap().as_bytes().as_slice())
            .unwrap()
            .public_key()
            .to_string(),
        key
    );

    // box2 holds the preshared key, as the configuration shows it, in its own state directory alone.
    let psk_text = common::line(&text, "PresharedKey");
    let psk = *WgPublicKey::from_str(psk_text).unwrap().as_bytes();
    let box2_dir = world.box2.dir.clone();
    assert_eq!(
        files_holding(&box2_dir, &psk, Path::new("/nothing")),
        [box2_dir.join("agent-state/spokes/3.psk")]
    );
    for needle in [&psk[..], psk_text.as_bytes()] {
        assert_eq!(
            files_holding(world.rig.path(), needle, &box2_dir),
            Vec::<PathBuf>::new(),
            "the hub's agent, admin directory and coordinator store hold no preshared key"
        );
    }
    let status = world.box2.status().await;
    let device = spoke(&status, "phone-b2");
    assert_eq!(
        (device["gateway"].clone(), device["psk_held"].clone()),
        (BOX2.into(), true.into())
    );
    assert_eq!(device["installed"], true, "{device}");
    assert_eq!(status["prepared"], serde_json::json!([]), "told and forgotten");
    // The hub lists it through box2, without its key.
    let hub = world.rig.status().await;
    let device = spoke(&hub, "phone-b2");
    assert_eq!(device["gateway_name"], "box2");
    assert_eq!(device["psk_held"], false);
    world.stop().await;
}

/// The internet exit in the split flow (DESIGN.md sections 9.1 and 9.2, rows 138 and 163): `prepare --exit
/// --dns` prints a line that asks for it, the hub signs the entry with the grant, box2's agent plans the exit
/// for the device, and its configuration routes everything into the tunnel with the resolver. Where the
/// line is run without `--exit`, the configuration reaches the mesh only, and says what grants the exit.
#[tokio::test(flavor = "current_thread")]
async fn a_device_prepared_with_the_exit_gets_the_full_tunnel_and_box2_plans_it() {
    let world = World::start(true).await;
    for (name, granted) in [("phone-x", true), ("phone-y", false)] {
        let screen = Screen::default();
        let args = PrepareArgs {
            name: name.into(),
            pubkey: None,
            lan_endpoint: None,
            exit: true,
            dns: vec!["198.51.100.53".parse().unwrap()],
        };
        let hub_side = async {
            let line = screen.line("  sudo hopak admin device add ").await;
            assert!(line.ends_with(" --exit --dns 198.51.100.53"), "{line}");
            let line = if granted {
                line
            } else {
                line.replace(" --exit --dns 198.51.100.53", "")
            };
            world.hub_runs(&line).await.unwrap();
            world.forward().await;
        };
        let (prepared, ()) = tokio::join!(
            prepare(&world.box2, &args, std::future::pending(), &screen),
            hub_side
        );
        let text = screen.text();
        prepared.unwrap_or_else(|error| panic!("prepare failed: {error:#}\n{text}"));
        let status = world.box2.status().await;
        assert_eq!(spoke(&status, name)["exit"], granted, "{status}");
        let planned = status["exit"]["spokes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|spoke| spoke["name"] == name);
        assert_eq!(planned, granted, "{status}");
        let allowed = common::line(&text, "AllowedIPs");
        if granted {
            assert!(allowed.ends_with(", 0.0.0.0/0, ::/0"), "{text}");
            assert_eq!(common::line(&text, "DNS"), "198.51.100.53", "{text}");
        } else {
            assert!(!allowed.contains("0.0.0.0/0"), "{text}");
            assert!(!text.contains("\nDNS = "), "{text}");
            assert!(
                text.contains(&format!(
                    "the roster entry has no internet exit (the command signed had no --exit): its \
                     configuration reaches the mesh only; `sudo hopak admin device exit {name} on"
                )),
                "{text}"
            );
        }
    }
    world.stop().await;
}

/// An interrupt of the waiting command cancels the device at box2's agent, which wipes the preshared key:
/// a roster the hub signs afterwards installs nothing, and both outputs say what to do.
#[tokio::test(flavor = "current_thread")]
async fn an_interrupted_prepare_leaves_no_key_and_a_late_signature_installs_nothing() {
    let world = World::start(true).await;
    let screen = Screen::default();
    let args = prepare_args("phone-b2");
    let (interrupt, interrupted) = tokio::sync::oneshot::channel::<()>();
    let cancel = async move {
        drop(interrupted.await);
    };
    let hub_side = async {
        let line = screen.line("  sudo hopak admin device add ").await;
        interrupt.send(()).unwrap();
        line
    };
    let (prepared, line) = tokio::join!(prepare(&world.box2, &args, cancel, &screen), hub_side);
    let error = format!("{:#}", prepared.unwrap_err());
    assert!(
        error.starts_with("cancelled: the local agent forgot the device"),
        "{error}"
    );
    assert_eq!(world.box2.status().await["prepared"], serde_json::json!([]));

    let report = world.hub_runs(&line).await.unwrap();
    assert!(
        report.contains("If that command had stopped already, the device cannot connect"),
        "{report}"
    );
    world.forward().await;
    let status = world.box2.status().await;
    let device = spoke(&status, "phone-b2");
    assert_eq!(
        (device["psk_held"].clone(), device["installed"].clone()),
        (false.into(), false.into())
    );
    assert!(!world.box2.dir.join("agent-state/spokes/3.psk").exists());
    world.stop().await;
}

/// `prepare` on a member without the gateway role, or without an address for devices, is refused before a
/// key is made, with what to do; nothing waits at its agent.
#[tokio::test(flavor = "current_thread")]
async fn prepare_on_a_member_that_is_no_gateway_is_refused_before_a_key_is_made() {
    let world = World::start(false).await;
    let screen = Screen::default();
    let error = prepare(
        &world.box2,
        &prepare_args("phone"),
        std::future::pending(),
        &screen,
    )
    .await
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("\"box2\" (node 2), has no gateway role in roster 2"),
        "{error}"
    );
    assert_eq!(screen.text(), "");
    assert_eq!(world.box2.status().await["prepared"], serde_json::json!([]));
    // A request that bypasses the command's own check is refused by the agent with the same rule.
    let request = wire::SpokePrepare {
        name: "phone".into(),
        wg_pub: WgSecretKey::from_bytes(&[0x21; 32]).public_key().into(),
        psk: vec![0x5A; 32],
    };
    let Some(Reply::Notice(notice)) = world.box2.request(Req::SpokePrepare(request)).await else {
        panic!("a notice");
    };
    assert!(notice.text.contains("has no gateway role"), "{}", notice.text);
    world.stop().await;
}

/// A node record of `node` of `mesh` with capability `cap`, signed by `identity`.
fn record_of(identity: &IdentitySecretKey, mesh: hopak_proto::MeshId, node: u32, cap: u32) -> wire::Signed {
    let issued_at = hopakd::wall_now().as_secs();
    let fill = u8::try_from(node).unwrap();
    let message = wire::NodeRecord {
        mesh_id: mesh.into(),
        node_id: node,
        seq: issued_at,
        wg_pub: WgSecretKey::from_bytes(&[0x60 ^ fill; 32]).public_key().into(),
        gw_pub: WgSecretKey::from_bytes(&[0x70 ^ fill; 32]).public_key().into(),
        wg_port: 51_821,
        gw_port: 51_820,
        cap,
        issued_at,
        not_after: issued_at + 7 * common::DAY,
        key_issued_at: issued_at,
        ..wire::NodeRecord::default()
    };
    let payload = hopak_proto::signed::encode_payload(&message).unwrap();
    identity
        .sign(&hopak_proto::NodeRecord::from_payload(payload).unwrap())
        .into_wire()
}

/// Roster 2 of `rig`: members `plain` (node 3, no gateway role), `bare` (4, a gateway without an address for
/// devices), `old` (5, a record of capability 2), `silent` (6, no record) and `fresh` (7, a record of this
/// version's capability), each a gateway but `plain`, and device `tab` (node 8) of the hub with the public
/// key this returns.
async fn gateways_of_every_kind(rig: &Rig) -> WgPublicKey {
    let identity = |fill| IdentitySecretKey::from_bytes(&[fill; 32]);
    let taken = WgSecretKey::from_bytes(&[0x33; 32]).public_key();
    let (mesh, _) = common::sign_edited(rig, |message, mesh| {
        for (node, name, roles, endpoint) in [
            (3, "plain", Roles::NONE, ""),
            (4, "bare", Roles::GATEWAY, ""),
            (5, "old", Roles::GATEWAY, BOX2_ENDPOINT),
            (6, "silent", Roles::GATEWAY, BOX2_ENDPOINT),
            (7, "fresh", Roles::GATEWAY, BOX2_ENDPOINT),
        ] {
            message.members.push(wire::Member {
                node_id: node,
                name: name.into(),
                identity_pub: identity(u8::try_from(node).unwrap()).public_key().to_wire(),
                roles: roles.bits(),
                spoke_endpoint: endpoint.into(),
                allowed_exits: Vec::new(),
                ..wire::Member::default()
            });
        }
        let commit = hopak_trust::Psk::from_bytes(&[0x34; 32]).commit(mesh, NodeId::new(8).unwrap());
        hopak::roster::add_spoke(
            message,
            NodeId::new(8).unwrap(),
            "tab",
            taken,
            NodeId::MIN,
            commit,
            0,
        );
    })
    .await;
    // The coordinator takes roster 2 from the agent before it judges the members' records by it.
    for _ in 0..250 {
        if rig.coordinator_serial().await >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for (node, cap) in [(5, 2), (7, hopakd::record::CAP)] {
        let record = record_of(&identity(u8::try_from(node).unwrap()), mesh, node, cap);
        publish(rig, record, node).await;
    }
    taken
}

/// Publishes `record` of node `node` to `rig`'s coordinator and waits until the hub's agent holds it.
async fn publish(rig: &Rig, record: wire::Signed, node: u32) {
    let mut coord = hopak::coord::CoordClient::connect(&rig.paths.coord_socket)
        .await
        .unwrap();
    let answer = coord
        .ask(Msg::PublishRecord(wire::PublishRecord { record: Some(record) }))
        .await
        .unwrap();
    assert!(matches!(answer, Msg::Ack(_)), "{answer:?}");
    for _ in 0..250 {
        let mut client = LocalClient::connect(&rig.paths.agent_socket).await.unwrap();
        let reply = client
            .request(&wire::LocalRequest::from(Req::Fetch(wire::LocalFetch {})))
            .await
            .unwrap();
        let Some(Reply::State(state)) = reply.reply else {
            panic!("a state");
        };
        if holds_record(&state.update.unwrap(), node) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no record of node {node}");
}

/// Before the passphrase is asked for (the passphrase file does not exist), `device add --gateway` refuses
/// an unknown member, a device or an invite named as gateway, a member without the gateway role, one
/// without an address for devices, one with no record or a record of a capability below 3, a name or a
/// public key that is taken, and the options that do not go together. A gateway that passes them all gets
/// as far as the passphrase.
#[tokio::test(flavor = "current_thread")]
async fn device_add_judges_the_gateway_before_the_passphrase() {
    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let hub = AgentTask::start(rig.path()).await;
    rig.init().await;
    let taken = gateways_of_every_kind(&rig).await;

    let key = WgSecretKey::from_bytes(&[0x21; 32]).public_key();
    let commit = hopak_proto::PskCommit::from_bytes([0xC0; 32]);
    let add = |name: &str, gateway: Option<&str>, key: Option<WgPublicKey>| SpokeAddArgs {
        name: name.into(),
        pubkey: key,
        expires: Expiry::After(180 * common::DAY),
        lan_endpoint: None,
        exit: false,
        dns: Vec::new(),
        gateway: gateway.map(str::to_owned),
        psk_commit: Some(commit),
        sign: hopak::args::SignArgs {
            force: true,
            passphrase_file: Some(rig.path().join("no-such-passphrase")),
        },
    };
    let mut lan = add("phone", Some("fresh"), Some(key));
    lan.lan_endpoint = Some("192.0.2.2".into());
    let cases = [
        (
            add("phone", Some("nobody"), Some(key)),
            "roster 2 lists no member \"nobody\"",
        ),
        (
            add("phone", Some("tab"), Some(key)),
            "\"tab\" is a device (node 8), not a member",
        ),
        (
            add("phone", Some("plain"), Some(key)),
            "\"plain\" (node 3) has no gateway role in roster 2",
        ),
        (
            add("phone", Some("bare"), Some(key)),
            "gateway \"bare\" has no address for devices in roster 2",
        ),
        (
            add("phone", Some("silent"), Some(key)),
            "gateway \"silent\" has published no node record",
        ),
        (
            add("phone", Some("old"), Some(key)),
            "gateway \"old\" runs a hopak that cannot take a device prepared there: its node record has \
             capability 2, and this needs 3",
        ),
        (
            add("plain", Some("fresh"), Some(key)),
            "the name \"plain\" is taken in roster 2",
        ),
        (
            add("phone", Some("fresh"), Some(taken)),
            "device \"tab\" has this public key already",
        ),
        (
            add("phone", None, Some(key)),
            "--psk-commit comes with --gateway and --pubkey",
        ),
        (
            add("phone", Some("fresh"), None),
            "--psk-commit comes with --gateway and --pubkey",
        ),
        (lan, "--lan-endpoint belongs to hopak device prepare on \"fresh\""),
    ];
    for (args, wanted) in cases {
        let mut out = Vec::new();
        let error = format!(
            "{:#}",
            admin::spoke_add(&rig.paths, &args, &mut out).await.unwrap_err()
        );
        assert!(error.starts_with(wanted), "{wanted:?}, not: {error}");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "",
            "nothing written for {wanted:?}"
        );
    }
    // A gateway that passes gets as far as the passphrase, and nothing is signed.
    let error = admin::spoke_add(
        &rig.paths,
        &add("phone", Some("fresh"), Some(key)),
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("no-such-passphrase"), "{error:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 2);
    hub.stop().await;
    coord.stop().await;
}
