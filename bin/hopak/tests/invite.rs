//! `hopak admin invite` and `hopak admin confirm` in process (DESIGN.md sections 3.3, 3.4 and 4.6): against
//! the real hub agent and the real coordinator of the rig, with a newcomer made by hand that redeems over the
//! coordinator's real enrolment path, `control::serve` over `tokio::io::duplex` with the control client of
//! `hopak-core` in the enrolment form. The token, the redemption and its fingerprint, the roster that
//! confirms, a wrong fingerprint, a rival redemption, a lapse and a late confirmation.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{AgentTask, ControlCoord, Rig};
use hopak::args::{ConfirmArgs, InviteArgs, RevokeArgs};
use hopak::coord::CoordClient;
use hopak::enrol;
use hopak::roster::Base;
use hopak::runner::{Clock, Random, Runner, Scripted};
use hopak_core::Mono;
use hopak_core::control::{
    AuthParams, ClientConfig, ControlClient, ControlIn, ControlOut, Form, Phase, Stored,
};
use hopak_proto::frame::{self, FrameDecoder};
use hopak_proto::signed::encode_payload;
use hopak_proto::token::IntroducerEndpoint;
use hopak_proto::wire::envelope::Msg;
use hopak_proto::{JoinToken, MeshId, NodeId, NodeRecord, Redemption, Ula, WallTime, WgPublicKey, wire};
use hopak_trust::{
    Anchor, AuthoritySecretKey, ChannelBinding, CredentialSecretKey, EnrolFingerprint, HelloNonce,
    IdentitySecretKey, InviteSeed, Passphrase, Signed, TrustState, WgSecretKey,
};
use hopakd::wall_now;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UnixListener;
use tokio::time::Instant;

/// How long the test waits for anything before it fails.
const WAIT: Duration = Duration::from_secs(20);
/// The hub's interface address on its LAN, which its record publishes and the token names.
const HUB_LAN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Standard output as a command writes it, readable while the command runs.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl Shared {
    fn text(&self) -> String {
        String::from_utf8(self.0.borrow().clone()).unwrap()
    }

    /// The token line, once the command printed it.
    async fn token(&self) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(line) = self.text().lines().find(|line| line.starts_with("hpk1.")) {
                return line.to_owned();
            }
            assert!(Instant::now() < deadline, "no token line in:\n{}", self.text());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn authority(rig: &Rig) -> AuthoritySecretKey {
    let passphrase = Passphrase::from_bytes(b"a passphrase for the test".to_vec());
    hopak::authority::AdminDir::new(&rig.paths.admin_dir)
        .open_key(&passphrase)
        .unwrap()
}

fn identity(byte: u8) -> IdentitySecretKey {
    IdentitySecretKey::from_bytes(&[byte; 32])
}

fn invite_args(rig: &Rig, name: &str) -> InviteArgs {
    InviteArgs {
        name: name.into(),
        tags: vec!["server".into()],
        roles: Vec::new(),
        expires: "15m".parse().unwrap(),
        sign: rig.sign(),
    }
}

fn confirm_args(rig: &Rig, name: &str, fingerprint: Option<String>) -> ConfirmArgs {
    ConfirmArgs {
        name: name.into(),
        fingerprint,
        sign: rig.sign(),
    }
}

/// The hub's state as its agent holds it, verified under the authority key.
async fn hub_base(rig: &Rig) -> (MeshId, Base) {
    use hopak_proto::wire::{local_reply::Reply, local_request::Req};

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
    let mesh = MeshId::try_from(state.mesh_id.as_slice()).unwrap();
    let base = Base::verify(mesh, authority(rig).public_key(), state.update.unwrap()).unwrap();
    (mesh, base)
}

/// Every file under `dir` that holds `needle`.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_holding(&path, needle));
        } else if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(needle.len()).any(|window| window == needle)
        {
            found.push(path.display().to_string());
        }
    }
    found
}

/// A newcomer made by hand from a token: the invite keys from its seed, a state pinned to the roster it
/// names, and the real control client in the enrolment form on a stream that the coordinator serves.
struct Newcomer {
    client: ControlClient,
    state: TrustState,
    io: DuplexStream,
    credential: CredentialSecretKey,
    mesh: MeshId,
    node: NodeId,
    started: Instant,
    acked: bool,
    notices: Vec<String>,
}

impl Newcomer {
    async fn connect(coord: &ControlCoord, text: &str, nonce: u8) -> Self {
        let token: JoinToken = text.parse().unwrap();
        let (mesh, node) = (token.mesh_id(), token.node_id());
        let seed = InviteSeed::from_bytes(token.expose_invite_seed());
        let credential = seed.credential_key(mesh, node).unwrap();
        let invite_wg = seed.wg_key(mesh, node).unwrap().public_key();
        // The coordinator admits the stream by its source: the invite's app address.
        let peer = SocketAddr::new(IpAddr::V6(Ula::from_mesh_id(&mesh).app(node)), 40_000);
        let io = coord.serve(peer);
        let host = token.coordinator();
        let config = ClientConfig {
            mesh,
            node,
            cap: 1,
            form: Form::Enrolment(AuthParams {
                coordinator: host.node_id(),
                binding: ChannelBinding::from_wg_keys(&host.wg_key(), &invite_wg),
                signer: credential.public_key(),
            }),
        };
        let state = TrustState::new(mesh, Anchor::from_token(&token));
        let (client, out) =
            ControlClient::new(config, HelloNonce::from_bytes([nonce; 32]), Mono::ZERO, &state);
        let mut newcomer = Self {
            client,
            state,
            io,
            credential,
            mesh,
            node,
            started: Instant::now(),
            acked: false,
            notices: Vec::new(),
        };
        newcomer.execute(out).await;
        newcomer
            .run_until(|newcomer| newcomer.client.phase() == Phase::Established)
            .await;
        assert_eq!(
            newcomer.client.phase(),
            Phase::Established,
            "{:?}",
            newcomer.notices
        );
        newcomer
    }

    fn now(&self) -> Mono {
        Mono::from_millis(u64::try_from(self.started.elapsed().as_millis()).unwrap())
    }

    async fn execute(&mut self, out: Vec<ControlOut>) {
        let mut queue: VecDeque<ControlOut> = out.into();
        while let Some(output) = queue.pop_front() {
            match output {
                ControlOut::Send(bytes) => {
                    let _ignored = self.io.write_all(&bytes).await;
                }
                ControlOut::SignHello(hello) => {
                    let signature = self.credential.sign_hello(self.mesh, &hello);
                    queue.extend(self.client.authenticate(signature, &self.state).unwrap());
                }
                ControlOut::Received(batch) => {
                    // The roster the token pins verifies under it: a wrong pin refuses it here.
                    let report = self.state.apply_batch(batch);
                    assert_eq!(report.refused(), 0, "the newcomer refused: {report:?}");
                    let now = self.now();
                    queue.extend(self.client.step(now, ControlIn::StateChanged, &self.state));
                }
                ControlOut::Ack(Stored::Nothing) => self.acked = true,
                ControlOut::Notice(notice) => self.notices.push(notice.text),
                _ => {}
            }
        }
    }

    async fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let mut buffer = vec![0_u8; 64 * 1024];
        while !done(self) && self.client.phase() != Phase::Closed {
            let read = tokio::time::timeout(WAIT, self.io.read(&mut buffer))
                .await
                .expect("the coordinator answers in time")
                .unwrap();
            let now = self.now();
            let out = if read == 0 {
                self.client.step(now, ControlIn::Ended, &self.state)
            } else {
                self.client
                    .step(now, ControlIn::Received(&buffer[..read]), &self.state)
            };
            self.execute(out).await;
        }
    }

    /// Sends the `Enrol` of `identity`: its redemption under the invite credential key and its first
    /// record. `true` when the coordinator acknowledged it, `false` when it sent a notice.
    async fn enrol(&mut self, identity: &IdentitySecretKey, mesh_key: WgPublicKey) -> bool {
        let now = wall_now().as_secs();
        let redemption = wire::Redemption {
            mesh_id: self.mesh.into(),
            node_id: self.node.into(),
            identity_pub: identity.public_key().to_wire(),
            time: now,
        };
        let redemption = Redemption::from_payload(encode_payload(&redemption).unwrap()).unwrap();
        let record = wire::NodeRecord {
            mesh_id: self.mesh.into(),
            node_id: self.node.into(),
            seq: now,
            wg_pub: mesh_key.into(),
            wg_port: 51_820,
            cap: 1,
            issued_at: now,
            not_after: now + 89 * 86_400,
            ..Default::default()
        };
        let record = NodeRecord::from_payload(encode_payload(&record).unwrap()).unwrap();
        let out = self
            .client
            .enrol(
                Signed::from_wire(self.credential.sign(&redemption).into_wire()).unwrap(),
                Signed::from_wire(identity.sign(&record).into_wire()).unwrap(),
            )
            .unwrap();
        self.execute(out).await;
        self.run_until(|newcomer| newcomer.acked || !newcomer.notices.is_empty())
            .await;
        self.acked
    }
}

/// A coordinator's admin socket that answers as the test says: every message it reads is handed to the
/// answer function, and what that returns is sent back in order. It stands in for a coordinator that is
/// behind or that lies, which may write any text into a `Notice` (DESIGN.md section 2.2).
struct FakeCoord {
    task: tokio::task::JoinHandle<()>,
}

type Answer = dyn Fn(&Msg) -> Vec<Msg> + Send + Sync;

impl FakeCoord {
    fn start(path: &Path, answer: Arc<Answer>) -> Self {
        let _ignored = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let mut decoder = FrameDecoder::new();
                    let mut buffer = vec![0_u8; 64 * 1024];
                    while let Ok(read) = stream.read(&mut buffer).await {
                        if read == 0 {
                            return;
                        }
                        let mut input = &buffer[..read];
                        while let Ok(Some(body)) = decoder.next_frame(&mut input) {
                            let Ok(msg) = frame::decode_envelope(&body) else {
                                continue;
                            };
                            for reply in answer(&msg) {
                                let mut bytes = Vec::new();
                                frame::encode(&wire::Envelope::from(reply), &mut bytes).unwrap();
                                if stream.write_all(&bytes).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self { task }
    }
}

impl Drop for FakeCoord {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The coordinator's answer to a `Hello` that holds roster `serial`.
fn hello_of(serial: u64) -> Msg {
    Msg::Hello(wire::Hello {
        cap: 1,
        mesh_id: Vec::new(),
        node_id: 0,
        heads: Some(wire::Heads {
            roster_serial: serial,
            ..wire::Heads::default()
        }),
        nonce_c: Vec::new(),
    })
}

/// The `Enrol` frames the coordinator at `rig` pushes on `admin.sock` after a `Hello`, within a second.
async fn pushed_enrols(rig: &Rig) -> Vec<wire::Enrol> {
    let mut coord = CoordClient::connect(&rig.paths.coord_socket).await.unwrap();
    coord
        .send(Msg::Hello(wire::Hello {
            cap: 1,
            mesh_id: Vec::new(),
            node_id: 0,
            heads: None,
            nonce_c: Vec::new(),
        }))
        .await
        .unwrap();
    let mut enrols = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(1);
    while let Ok(received) = tokio::time::timeout_at(deadline, coord.receive()).await {
        if let Msg::Enrol(enrol) = received.unwrap() {
            enrols.push(enrol);
        }
    }
    enrols
}

/// A clock `offset` seconds ahead of the system's, which the test moves.
fn moved_clock(offset: &Arc<AtomicU64>) -> Clock {
    let offset = Arc::clone(offset);
    Clock::from_fn(move || WallTime::from(wall_now().as_secs() + offset.load(Ordering::Relaxed)))
}

/// Runs `invite <name>` without a terminal until it prints its token, then moves its clock an hour on, so
/// that its wait ends at the lapse: its error, its output and the token.
async fn lapsed_invite(rig: &Rig, name: &str) -> (anyhow::Error, String, String) {
    let offset = Arc::new(AtomicU64::new(0));
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: moved_clock(&offset),
        console: &mut stdin,
        random: Random::system(),
    };
    let out = Shared::default();
    let mut args = invite_args(rig, name);
    args.sign.force = true;
    let mut writer = out.clone();
    let invited = Box::pin(enrol::invite(&rig.paths, &args, &mut runner, &mut writer));
    let lapse = async {
        let text = out.token().await;
        offset.store(3600, Ordering::Relaxed);
        text
    };
    let (invited, text) = Box::pin(tokio::time::timeout(WAIT, async { tokio::join!(invited, lapse) }))
        .await
        .expect("the wait ends at the lapse");
    (invited.unwrap_err(), out.text(), text)
}

/// The rig of most tests: the composed coordinator, an agent that publishes [`HUB_LAN`], `init`.
async fn hub() -> (Rig, ControlCoord, AgentTask) {
    let rig = Rig::new();
    let coord = ControlCoord::start(rig.path());
    let agent = AgentTask::start_with(rig.path(), Some(vec![IpAddr::V4(HUB_LAN)])).await;
    rig.init().await;
    (rig, coord, agent)
}

/// Runs `invite box2` without a terminal while a newcomer redeems the token it prints with the identity key
/// `identity(0x21)`; with `rival`, a second holder of the token then redeems it with another identity key,
/// which the coordinator refuses. The command's output and the token.
async fn invite_and_redeem(rig: &Rig, coord: &ControlCoord, rival: bool) -> (String, String) {
    redeemed_invite(rig, coord, "box2", 0x21, rival).await
}

/// [`invite_and_redeem`] for an invite named `name`, redeemed with `identity(who)`.
async fn redeemed_invite(
    rig: &Rig,
    coord: &ControlCoord,
    name: &str,
    who: u8,
    rival: bool,
) -> (String, String) {
    let out = Shared::default();
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let args = invite_args(rig, name);
    let mut writer = out.clone();
    let invited = enrol::invite(&rig.paths, &args, &mut runner, &mut writer);
    let redeemed = async {
        let text = out.token().await;
        let mut newcomer = Newcomer::connect(coord, &text, 0xE0).await;
        let key = WgSecretKey::from_bytes(&[who.wrapping_add(0x0D); 32]).public_key();
        let acked = newcomer.enrol(&identity(who), key).await;
        assert!(acked, "{:?}", newcomer.notices);
        if rival {
            let mut rival = Newcomer::connect(coord, &text, 0xE1).await;
            let key = WgSecretKey::from_bytes(&[0x2F; 32]).public_key();
            assert!(!rival.enrol(&identity(0x22), key).await);
            assert_eq!(rival.notices.len(), 1, "{:?}", rival.notices);
            // The coordinator's answer to a second identity key for a redeemed invite, and no other refusal.
            assert!(
                rival.notices[0].contains("was redeemed with another identity key"),
                "{:?}",
                rival.notices
            );
        }
        text
    };
    let (invited, text) = tokio::join!(invited, redeemed);
    invited.unwrap();
    (out.text(), text)
}

#[tokio::test(flavor = "current_thread")]
async fn invite_prints_the_token_on_one_line_and_shows_the_redemption_and_a_rival_is_refused() {
    let (rig, coord, agent) = hub().await;
    let status = rig.status().await;
    // The lapse is read off the clock while the invite signs, somewhere between these two readings.
    let before = wall_now().as_secs();
    let (printed, text) = invite_and_redeem(&rig, &coord, true).await;
    let after = wall_now().as_secs();

    // The token: the roster it pins, the authority, the hub as introducer and coordinator.
    let token: JoinToken = text.parse().unwrap();
    let (mesh, base) = hub_base(&rig).await;
    assert_eq!(base.roster().serial().get(), 2, "{printed}");
    assert_eq!(token.mesh_id(), mesh);
    assert_eq!(token.roster_serial().get(), 2);
    assert_eq!(token.roster_hash(), hopak_trust::roster_hash(base.roster()));
    assert_eq!(token.authority_key(), Some(&authority(&rig).public_key()));
    let hub_key: WgPublicKey = status["node"]["mesh_key"].as_str().unwrap().parse().unwrap();
    let mesh_port = u16::try_from(status["node"]["mesh_port"].as_u64().unwrap()).unwrap();
    let introducer = token.introducer();
    assert_eq!(u16::from(introducer.node_id()), 1);
    assert_eq!(introducer.wg_key(), hub_key);
    let lan = SocketAddr::new(IpAddr::V4(HUB_LAN), mesh_port);
    assert_eq!(introducer.endpoints(), [IntroducerEndpoint::Local(lan)]);
    assert_eq!(u16::from(token.coordinator().node_id()), 1);
    assert_eq!(token.coordinator().wg_key(), hub_key);
    let node = token.node_id();
    assert_eq!(u16::from(node), 2);
    let lapses = token.not_after().as_secs();
    assert!(
        (before + 900..=after + 900).contains(&lapses),
        "lapses at {lapses}, not 15 minutes after a time in [{before}, {after}]"
    );
    assert!(!token.is_dial_out());
    let invite = base.roster().invite(node).unwrap();
    assert_eq!(invite.name().as_str(), "box2");
    assert_eq!(invite.not_after(), token.not_after());
    let mut shown = Vec::new();
    hopak::status::render(&rig.status().await, &mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    // With an agent that lists its invites, or one that shows only the invite peer.
    assert!(
        shown.contains("open invites") && shown.contains("node 2"),
        "{shown}"
    );

    // The token stands alone on one line of standard output, and nowhere else: no other line, no file.
    let lines: Vec<&str> = printed.lines().filter(|line| line.contains(&text)).collect();
    assert_eq!(lines, [text.as_str()], "{printed}");
    let starts = printed.lines().filter(|line| line.starts_with("hpk1.")).count();
    assert_eq!(starts, 1, "{printed}");
    let encoded = text.strip_prefix("hpk1.").unwrap();
    assert_eq!(
        files_holding(rig.path(), encoded.as_bytes()),
        Vec::<String>::new()
    );

    // The redemption is shown with the fingerprint of the identity key the newcomer made, and how to
    // confirm it.
    let fingerprint = EnrolFingerprint::of(mesh, node, &identity(0x21).public_key());
    assert!(
        printed.contains(&format!("enrolment fingerprint: {fingerprint}\n")),
        "{printed}"
    );
    assert!(
        printed.contains("to confirm: ") && printed.contains("hopak admin confirm box2"),
        "{printed}"
    );
    // The fingerprint stands on its line alone: the command to confirm leaves it for the owner to fill in
    // from what join printed, so that pasting it does not compare the redemption with itself.
    let shown: Vec<&str> = printed
        .lines()
        .filter(|line| line.contains(&fingerprint.to_string()))
        .collect();
    assert_eq!(
        shown,
        [format!("enrolment fingerprint: {fingerprint}")],
        "{printed}"
    );

    // The rival's redemption was refused: the one the coordinator holds is the first identity's, which a
    // confirmation with its fingerprint makes the member.
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let args = confirm_args(&rig, "box2", Some(fingerprint.to_string()));
    enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap();
    let (_, base) = hub_base(&rig).await;
    assert_eq!(
        base.roster().member(node).unwrap().identity_key(),
        identity(0x21).public_key()
    );
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn confirm_signs_the_member_only_with_the_fingerprint_of_the_redemption() {
    let (rig, coord, agent) = hub().await;
    let (_, text) = invite_and_redeem(&rig, &coord, false).await;
    let token: JoinToken = text.parse().unwrap();
    let (mesh, node) = (token.mesh_id(), token.node_id());
    let fingerprint = EnrolFingerprint::of(mesh, node, &identity(0x21).public_key());
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };

    // A wrong fingerprint signs nothing.
    let wrong = EnrolFingerprint::of(mesh, node, &identity(0x22).public_key()).to_string();
    let args = confirm_args(&rig, "box2", Some(wrong));
    let err = enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap_err();
    let shown = format!("{err:#}");
    assert!(shown.contains("nothing was signed"), "{shown}");
    assert!(!shown.contains(&text));
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    // Without a terminal and without --fingerprint, nothing is signed either.
    let args = confirm_args(&rig, "box2", None);
    let err = enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("no terminal"), "{err:#}");
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    // On a terminal, the owner is shown the fingerprint and asked; "no", or the end of the input, signs
    // nothing.
    for answers in [&b"no\n"[..], b""] {
        let mut terminal = Scripted::terminal(answers.to_vec());
        let mut asked = Runner {
            clock: Clock::system(),
            console: &mut terminal,
            random: Random::system(),
        };
        let mut shown = Vec::new();
        let err = enrol::confirm(&rig.paths, &args, &mut asked, &mut shown)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("not confirmed"), "{err:#}");
        let shown = String::from_utf8(shown).unwrap();
        assert!(
            shown.contains(&format!("enrolment fingerprint: {fingerprint}\n"))
                && shown.contains("type yes to confirm: "),
            "{shown}"
        );
        assert_eq!(rig.status().await["roster"]["serial"], 2);
    }

    // The right one, as an owner might type it, signs roster 3: the member in place of the invite.
    let given = fingerprint.to_string().to_lowercase();
    let mut confirmed = Vec::new();
    let args = confirm_args(&rig, "box2", Some(given));
    enrol::confirm(&rig.paths, &args, &mut runner, &mut confirmed)
        .await
        .unwrap();
    let confirmed = String::from_utf8(confirmed).unwrap();
    let agent_step = common::position(&confirmed, "agent: holds roster 3");
    let coord_step = common::position(&confirmed, "coordinator: holds roster 3");
    assert!(agent_step < coord_step, "{confirmed}");
    assert!(!confirmed.contains(&text), "{confirmed}");
    let (_, base) = hub_base(&rig).await;
    let roster = base.roster();
    assert_eq!(roster.serial().get(), 3);
    assert_eq!(roster.invites(), []);
    let member = roster.member(node).expect("the newcomer is a member");
    assert_eq!(member.name().as_str(), "box2");
    assert_eq!(member.identity_key(), identity(0x21).public_key());
    let tags: Vec<&str> = member.tags().iter().map(hopak_proto::Tag::as_str).collect();
    assert_eq!(tags, ["server"]);

    // The coordinator stores the first record of the confirmed redemption, and the hub builds the
    // member's peer from it (section 3.4).
    let deadline = Instant::now() + WAIT;
    loop {
        let status = rig.status().await;
        let peers = status["netmap"]["peers"].as_array().unwrap().clone();
        if peers
            .iter()
            .any(|peer| peer["kind"] == "member" && peer["name"] == "box2")
        {
            break;
        }
        assert!(Instant::now() < deadline, "no peer for box2: {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Confirming again finds a member and signs nothing, without --force: the stale-base check guards
    // signing alone.
    let mut again = Vec::new();
    let args = confirm_args(&rig, "box2", None);
    enrol::confirm(&rig.paths, &args, &mut runner, &mut again)
        .await
        .unwrap();
    let again = String::from_utf8(again).unwrap();
    assert!(again.contains("is a member already"), "{again}");
    assert_eq!(rig.status().await["roster"]["serial"], 3);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn invite_on_a_terminal_signs_the_member_on_a_yes_and_an_unredeemed_invite_lapses() {
    let (rig, coord, agent) = hub().await;
    let out = Shared::default();
    let mut terminal = Scripted::terminal(b"yes\n".to_vec());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut terminal,
        random: Random::system(),
    };
    let args = invite_args(&rig, "box2");
    let mut writer = out.clone();
    let invited = enrol::invite(&rig.paths, &args, &mut runner, &mut writer);
    let redeemed = async {
        let text = out.token().await;
        let mut newcomer = Newcomer::connect(&coord, &text, 0xE0).await;
        let key = WgSecretKey::from_bytes(&[0x2E; 32]).public_key();
        assert!(newcomer.enrol(&identity(0x21), key).await);
    };
    let (invited, ()) = tokio::join!(invited, redeemed);
    invited.unwrap();
    let printed = out.text();
    assert!(printed.contains("type yes to confirm: "), "{printed}");
    assert!(printed.contains("signed: roster 3"), "{printed}");
    assert!(printed.contains("confirmed: \"box2\" is member 2"), "{printed}");
    let (_, base) = hub_base(&rig).await;
    assert!(base.roster().member_by_name("box2").is_some());

    // An invite nobody redeems: its wait ends at the lapse by the runner's clock, with exit status 1.
    let offset = Arc::new(AtomicU64::new(0));
    let clock = {
        let offset = Arc::clone(&offset);
        Clock::from_fn(move || WallTime::from(wall_now().as_secs() + offset.load(Ordering::Relaxed)))
    };
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock,
        console: &mut stdin,
        random: Random::system(),
    };
    let out = Shared::default();
    let mut args = invite_args(&rig, "box3");
    args.sign.force = true;
    let mut writer = out.clone();
    let invited = enrol::invite(&rig.paths, &args, &mut runner, &mut writer);
    let lapse = async {
        let text = out.token().await;
        offset.store(3600, Ordering::Relaxed);
        text
    };
    // A wait that should end at the lapse and does not fails the test instead of hanging it.
    let (invited, text) = Box::pin(tokio::time::timeout(WAIT, async { tokio::join!(invited, lapse) }))
        .await
        .expect("the wait ends at the lapse");
    let err = invited.unwrap_err();
    let shown = format!("{err:#}");
    assert!(shown.contains("no redemption of invite \"box3\""), "{shown}");
    assert!(!shown.contains(&text));

    // confirm finds no redemption: the exit status the rigs retry on.
    let given = "AAAA AAAA AAAA AAAA AAAA AAAA AA".to_owned();
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut args = confirm_args(&rig, "box3", Some(given));
    args.sign.force = true;
    let started = Instant::now();
    let err = enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("no redemption for box3 yet"),
        "{err:#}"
    );
    assert!(
        started.elapsed() >= enrol::COLLECT,
        "it waited for the coordinator's push"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 4);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_redemption_taken_in_time_is_confirmed_after_the_invite_lapsed() {
    let (rig, coord, agent) = hub().await;
    let (_, text) = invite_and_redeem(&rig, &coord, false).await;
    let mut stdin = Scripted::piped(Vec::new());
    let token: JoinToken = text.parse().unwrap();

    // An hour later by the confirming clock, the invite has lapsed; the redemption is still good.
    let late = Clock::from_fn(|| WallTime::from(wall_now().as_secs() + 3600));
    let mut runner = Runner {
        clock: late,
        console: &mut stdin,
        random: Random::system(),
    };
    let fingerprint = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity(0x21).public_key());
    let mut confirmed = Vec::new();
    let args = confirm_args(&rig, "box2", Some(fingerprint.to_string()));
    enrol::confirm(&rig.paths, &args, &mut runner, &mut confirmed)
        .await
        .unwrap();
    let confirmed = String::from_utf8(confirmed).unwrap();
    assert!(
        confirmed.contains("the invite lapsed at") && confirmed.contains("signed: roster 3"),
        "{confirmed}"
    );
    let (_, base) = hub_base(&rig).await;
    assert!(base.roster().member(token.node_id()).is_some());
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn confirm_takes_the_redemption_of_its_own_invite_among_those_the_coordinator_holds() {
    let (rig, coord, agent) = hub().await;
    let (_, box2) = invite_and_redeem(&rig, &coord, false).await;
    let (printed, box3) = redeemed_invite(&rig, &coord, "box3", 0x31, false).await;
    let box2: JoinToken = box2.parse().unwrap();
    let box3: JoinToken = box3.parse().unwrap();
    assert_eq!((u16::from(box2.node_id()), u16::from(box3.node_id())), (2, 3));
    // The coordinator pushes both redemptions, box2's first; each invite shows its own.
    let mesh = box3.mesh_id();
    let fingerprint = EnrolFingerprint::of(mesh, box3.node_id(), &identity(0x31).public_key());
    assert!(
        printed.contains(&format!("enrolment fingerprint: {fingerprint}\n")),
        "{printed}"
    );
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut confirmed = Vec::new();
    let args = confirm_args(&rig, "box3", Some(fingerprint.to_string()));
    enrol::confirm(&rig.paths, &args, &mut runner, &mut confirmed)
        .await
        .unwrap();
    let (_, base) = hub_base(&rig).await;
    let member = base.roster().member(box3.node_id()).unwrap();
    assert_eq!(member.identity_key(), identity(0x31).public_key());
    assert!(
        base.roster().invite(box2.node_id()).is_some(),
        "box2 is still an invite"
    );
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_invite_is_refused_before_signing_while_the_coordinator_host_has_no_endpoint() {
    let rig = Rig::new();
    let coord = ControlCoord::start(rig.path());
    // An agent that reads no interface addresses publishes no local endpoint, and roster 1 has no static.
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut out = Vec::new();
    let err = enrol::invite(&rig.paths, &invite_args(&rig, "box2"), &mut runner, &mut out)
        .await
        .unwrap_err();
    let shown = format!("{err:#}");
    assert!(
        shown.contains("neither a static endpoint nor a local endpoint"),
        "{shown}"
    );
    assert!(shown.contains("within a minute"), "{shown}");
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("signed:") && !out.contains("hpk1."), "{out}");
    assert_eq!(rig.status().await["roster"]["serial"], 1);
    let last = std::fs::read_to_string(rig.paths.admin_dir.join("last-signed")).unwrap();
    assert!(last.starts_with("serial 1\n"), "{last}");

    // A name that is taken is refused as well.
    let err = enrol::invite(
        &rig.paths,
        &invite_args(&rig, "hub"),
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("is taken"), "{err:#}");
    // And confirm of a name the roster does not know.
    let err = enrol::confirm(
        &rig.paths,
        &confirm_args(&rig, "nobody", None),
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("there is no invite \"nobody\""),
        "{err:#}"
    );
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_invite_holds_its_name_until_revoke_withdraws_it_and_its_node_id_is_never_issued_again() {
    let (rig, coord, agent) = hub().await;
    // Nobody redeems box2's token: the wait ends at the lapse, and says how to free the name.
    let (err, _, text) = lapsed_invite(&rig, "box2").await;
    let shown = format!("{err:#}");
    assert!(shown.contains("hopak admin revoke box2"), "{shown}");
    assert!(!shown.contains(&text));
    let lapsed: JoinToken = text.parse().unwrap();
    assert_eq!(u16::from(lapsed.node_id()), 2);

    // The roster still lists the lapsed invite, so a new invite of that name is refused, with the way out.
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let err = enrol::invite(
        &rig.paths,
        &invite_args(&rig, "box2"),
        &mut runner,
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    let shown = format!("{err:#}");
    assert!(
        shown.contains("is taken") && shown.contains("hopak admin revoke box2"),
        "{shown}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    // revoke takes the invite: the entry goes, its node id is tombstoned.
    let mut out = Vec::new();
    let args = RevokeArgs {
        names: vec!["box2".into()],
        prune_policy: false,
        sign: rig.sign(),
    };
    common::revoke(&rig.paths, &args, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("invite \"box2\", node 2"), "{out}");
    let (_, base) = hub_base(&rig).await;
    assert_eq!(base.roster().serial().get(), 3);
    assert_eq!(base.roster().invites(), []);
    assert!(
        base.roster().tombstones().contains(&lapsed.node_id()),
        "{:?}",
        base.roster().tombstones()
    );

    // The name is free again, and the new invite has a node id never issued before.
    let (_, _, again) = lapsed_invite(&rig, "box2").await;
    let again: JoinToken = again.parse().unwrap();
    assert_eq!(u16::from(again.node_id()), 3);
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn confirm_of_a_member_tells_a_coordinator_that_is_behind_from_one_that_waits_for_the_record() {
    let (rig, coord, agent) = hub().await;
    let (_, text) = invite_and_redeem(&rig, &coord, false).await;
    let token: JoinToken = text.parse().unwrap();
    let fingerprint = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity(0x21).public_key());
    let enrols = pushed_enrols(&rig).await;
    assert_eq!(enrols.len(), 1);
    coord.stop().await;

    // A coordinator that holds roster 2 and the redemption as pending, and stays at roster 2.
    let held = Arc::new(AtomicU64::new(2));
    let answer: Arc<Answer> = {
        let held = Arc::clone(&held);
        let enrol = enrols[0].clone();
        Arc::new(move |msg: &Msg| match msg {
            Msg::Hello(_) => vec![hello_of(held.load(Ordering::Relaxed)), Msg::Enrol(enrol.clone())],
            Msg::SubmitRoster(_) => vec![Msg::Ack(wire::Ack {
                stored: Some(wire::ack::Stored::RosterSerial(held.load(Ordering::Relaxed))),
            })],
            _ => Vec::new(),
        })
    };
    let fake = FakeCoord::start(&rig.paths.coord_socket, answer);
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut out = Vec::new();
    let args = confirm_args(&rig, "box2", Some(fingerprint.to_string()));
    enrol::confirm(&rig.paths, &args, &mut runner, &mut out)
        .await
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("coordinator: holds roster 2, older than 3"), "{out}");

    // Behind: it still holds the redemption as pending, which is no record refused.
    let mut again = Vec::new();
    let args = confirm_args(&rig, "box2", None);
    enrol::confirm(&rig.paths, &args, &mut runner, &mut again)
        .await
        .unwrap();
    let again = String::from_utf8(again).unwrap();
    assert!(again.contains("is a member already"), "{again}");
    assert!(again.contains("holds roster 2, older than roster 3"), "{again}");
    assert!(!again.contains("as confirmed"), "{again}");

    // At roster 3, a redemption it still sends is one whose first record the record rules refuse.
    held.store(3, Ordering::Relaxed);
    let mut again = Vec::new();
    enrol::confirm(&rig.paths, &args, &mut runner, &mut again)
        .await
        .unwrap();
    let again = String::from_utf8(again).unwrap();
    assert!(
        again.contains("as confirmed and waits for its first record"),
        "{again}"
    );
    drop(fake);
    agent.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_coordinator_notice_neither_forges_a_token_line_nor_reaches_the_terminal_raw() {
    // A coordinator that lies: its notices hold a line that looks like a token, and a sequence that would
    // conceal what follows on a terminal.
    const FORGED: &str = "x\nhpk1.AAAAforged\r\x1b[8m";
    let (rig, coord, agent) = hub().await;
    coord.stop().await;
    let answer: Arc<Answer> = Arc::new(|msg: &Msg| {
        let notice = Msg::Notice(wire::Notice {
            code: 0,
            retry_after_s: 0,
            text: FORGED.into(),
        });
        match msg {
            Msg::Hello(_) | Msg::SubmitRoster(_) => vec![notice],
            _ => Vec::new(),
        }
    });
    let fake = FakeCoord::start(&rig.paths.coord_socket, answer);
    let (err, printed, text) = lapsed_invite(&rig, "box2").await;
    let starts: Vec<&str> = printed.lines().filter(|line| line.starts_with("hpk1.")).collect();
    assert_eq!(starts, [text.as_str()], "{printed}");
    assert!(printed.contains("refused roster 2"), "{printed}");
    assert!(
        !printed.contains('\x1b') && !printed.contains('\r'),
        "{printed:?}"
    );
    assert!(printed.contains("x\\nhpk1.AAAAforged"), "{printed}");
    let shown = format!("{err:#}");
    assert!(!shown.contains('\x1b') && !shown.contains('\n'), "{shown:?}");
    drop(fake);
    agent.stop().await;
}

#[test]
fn the_cli_counts_the_coordinators_hold_of_an_unconfirmed_redemption() {
    assert_eq!(enrol::REDEMPTION_HOLD, hopak_coord::REDEMPTION_HOLD);
}

#[tokio::test(flavor = "current_thread")]
async fn a_redemption_is_not_confirmed_once_the_coordinator_would_have_dropped_it() {
    let (rig, coord, agent) = hub().await;
    let (_, text) = invite_and_redeem(&rig, &coord, false).await;
    let token: JoinToken = text.parse().unwrap();
    let fingerprint = EnrolFingerprint::of(token.mesh_id(), token.node_id(), &identity(0x21).public_key());
    let mut stdin = Scripted::piped(Vec::new());
    // A day and an hour after the lapse: the coordinator drops a redemption unconfirmed for 24 hours, and
    // one it still sends then was not taken while the invite was open.
    let lapse = token.not_after().as_secs();
    let mut runner = Runner {
        clock: Clock::from_fn(move || WallTime::from(lapse + 25 * 3600)),
        console: &mut stdin,
        random: Random::system(),
    };
    let args = confirm_args(&rig, "box2", Some(fingerprint.to_string()));
    let err = enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap_err();
    let shown = format!("{err:#}");
    assert!(
        shown.contains("nothing was signed") && shown.contains("24 hours or more ago"),
        "{shown}"
    );
    assert_eq!(rig.status().await["roster"]["serial"], 2);

    // Just inside the hold, it is still the late confirmation section 3.4 allows.
    let mut runner = Runner {
        clock: Clock::from_fn(move || WallTime::from(lapse + 24 * 3600 - 60)),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut confirmed = Vec::new();
    enrol::confirm(&rig.paths, &args, &mut runner, &mut confirmed)
        .await
        .unwrap();
    let confirmed = String::from_utf8(confirmed).unwrap();
    assert!(
        confirmed.contains("the invite lapsed at") && confirmed.contains("signed: roster 3"),
        "{confirmed}"
    );
    agent.stop().await;
    coord.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_withdraws_an_invite_whose_token_was_not_shown_and_voids_a_held_redemption() {
    let (rig, coord, agent) = hub().await;
    // The agent applies roster 2 and cannot cache it, as on a full disk: invite fails before its token is
    // shown, and the roster that lists the invite exists. The error says how to withdraw it.
    let blocker = rig.path().join("agent-state/cache.bin.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let mut stdin = Scripted::piped(Vec::new());
    let mut runner = Runner {
        clock: Clock::system(),
        console: &mut stdin,
        random: Random::system(),
    };
    let mut out = Vec::new();
    let err = enrol::invite(&rig.paths, &invite_args(&rig, "box2"), &mut runner, &mut out)
        .await
        .unwrap_err();
    let shown = format!("{err:#}");
    assert!(
        shown.contains("whose token was not shown") && shown.contains("hopak admin revoke box2"),
        "{shown}"
    );
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("hpk1."), "{out}");
    std::fs::remove_dir(&blocker).unwrap();
    let args = RevokeArgs {
        names: vec!["box2".into()],
        prune_policy: false,
        sign: rig.sign(),
    };
    let mut out = Vec::new();
    common::revoke(&rig.paths, &args, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("withdrawn: invite \"box2\", node 2"), "{out}");
    let (_, base) = hub_base(&rig).await;
    assert_eq!(base.roster().invites(), []);

    // A redeemed invite: the coordinator holds the redemption until the roster that withdraws the invite,
    // which makes it void; nothing is left to confirm.
    let (_, text) = redeemed_invite(&rig, &coord, "box3", 0x31, false).await;
    let token: JoinToken = text.parse().unwrap();
    assert_eq!(u16::from(token.node_id()), 3);
    assert_eq!(pushed_enrols(&rig).await.len(), 1);
    let args = RevokeArgs {
        names: vec!["box3".into()],
        prune_policy: false,
        sign: rig.sign(),
    };
    let mut out = Vec::new();
    common::revoke(&rig.paths, &args, &mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("withdrawn: invite \"box3\", node 3"), "{out}");
    assert!(out.contains("coordinator: holds roster"), "{out}");
    assert_eq!(pushed_enrols(&rig).await.len(), 0);
    let args = confirm_args(&rig, "box3", None);
    let err = enrol::confirm(&rig.paths, &args, &mut runner, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("there is no invite \"box3\""),
        "{err:#}"
    );
    agent.stop().await;
    coord.stop().await;
}
