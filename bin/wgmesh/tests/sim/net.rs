//! The simulated network between the newcomer and the coordinator host: its TCP control streams cross the
//! newcomer's `wgm0` and the hub's, which the simulation plays from each agent's own status.
//!
//! WireGuard sends a packet only through a peer whose allowed addresses hold its destination, under the
//! device's own key, and takes one only from a peer whose key is the sender's and whose allowed addresses
//! hold its source. A key it does not know gets no answer at all: no reset and no ICMP comes back. An agent
//! without devices shows in its status what it would configure (`netmap.peers`, and a newcomer's
//! `bootstrap`), so the simulation judges every packet by both agents' plans, read when the packet crosses:
//!
//! - **The newcomer's half.** The key its `wgm0` holds: the mesh key once a netmap is built, the bootstrap
//!   tunnel's key in use before (DESIGN.md section 3.4, row 117). The peer whose allowed addresses hold the
//!   coordinator host's app address: the hub's key at the hub's `wgm0` endpoint, both taken from the hub,
//!   not from the newcomer. With no such peer, or without the newcomer's app address on the tunnel, there
//!   is no route, and a connection fails at once as "network unreachable"; a real agent with devices would
//!   not have tried (it waits for `wgm0`), so [`Attempt::held`] keeps the key `wgm0` held for the test to
//!   compare with the attempt's. A peer with another key or endpoint is a black hole.
//! - **The hub's half.** A peer on the hub's `wgm0` whose key is the one the newcomer's `wgm0` holds and
//!   whose allowed addresses hold the newcomer's app address.
//! - **The handshake** (DESIGN.md section 14: at most one initiation per 5 s, and the staged queue; [R2]
//!   section 6). A packet crosses on a session, which a handshake initiation the hub answered made under the
//!   key `wgm0` still holds. Without one, the newcomer's `wgm0` holds the packet and sends an initiation at
//!   once if none went out in the last 5 s, and otherwise when it sends the last one again, which it does
//!   5 s and a jitter of up to 333 ms (the seed's) after it. Each initiation is judged by both halves when it
//!   goes out; the held SYNs cross at the first the hub answers. TCP's own SYN retransmissions wait in that
//!   queue and add no initiation. So the agent's 10 s connect time-out gives an attempt two initiations at
//!   most. Three choices of the model's own, where neither the design nor [R2] says: a switch of the key
//!   `wgm0` holds ends the session and lets the next packet initiate at once; a session ends as soon as the
//!   hub drops the peer, where the kernel's newcomer learns it only later, from its own timers; and the
//!   kernel's retransmissions and the bootstrap peer's 25 s keepalive between two attempts are not played,
//!   so an attempt that starts 5 s or more after the last initiation initiates at once, where the kernel,
//!   which kept initiating, may wait up to 5.33 s more for a peer the hub took meanwhile.
//! - **The coordinator's listener.** A connection that crosses while no coordinator runs is refused: the
//!   hub's kernel answers it with a reset. A coordinator that starts again holds no TCP listener until the
//!   hub's agent hands it one on its next stream to it (decision-log row 104), which the hub's agent
//!   opens after its own back-off. The hub's agent here has no devices and hands nothing over, so the
//!   simulation takes the hub's status showing it connected to the new coordinator as the hand-over, and
//!   refuses the connections before it. A regression in the hand-over itself (the agent not binding again
//!   for a new stream) is not seen here; `bin/wgmeshd/tests/handover.rs` covers it.
//! - **An open stream** is judged again for every chunk, both ways, when it crosses: once either half no
//!   longer lets it through, or the session is gone, what either end sends is lost. That is how the
//!   enrolment stream ends after the confirmation (decision-log row 103): the hub takes the member roster
//!   before the coordinator does and drops the invite peer, so the coordinator's last words never arrive,
//!   and the newcomer hears nothing for 8 s. TCP's retransmission of data is not played: a stream whose
//!   path went away is not given it back. Bytes cross in whole frames, so that a frame can be dropped or
//!   added without breaking the framing.
//! - **A partition** ([`SimNet::cut`]) black-holes everything the newcomer sends while it lasts.
//! - **A lost `Ack`** ([`AckLoss`]): the next `Ack` the coordinator sends the newcomer is dropped, and
//!   with [`AckLoss::AndEnd`] the stream ends there, both ways.
//! - **A forged frame** ([`SimNet::inject`]) is written to the newcomer as if the coordinator sent it.
//! - **A withheld roster** ([`Withhold`]): from the moment the coordinator withholds, a roster above the
//!   serial it names is taken out of every `Update` the newcomer sends it, as the stand-ins in front of its
//!   sockets take it out of what the hub's agent and the owner send (`sim/liar.rs`), and an `Update` left
//!   empty does not arrive. Every roster an `Update` brings the newcomer is noted ([`SimNet::rosters_down`]).
//!
//! The newcomer's `wgm0` outlives its agent, as a kernel device does: while the agent restarts, the device
//! stays as the agent last showed it. A stream that both halves let through is served by the real
//! coordinator's `control::serve`, from the newcomer's app address, through a relay that writes the name of
//! every frame that crosses to the trace.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use wgmesh::runner::Random;
use wgmesh_coord::control::{self, ControlContext};
use wgmesh_proto::frame::{FrameDecoder, decode_envelope};
use wgmesh_proto::wire::envelope::Msg;
use wgmesh_proto::{NodeId, WgPublicKey};
use wgmeshd::{Connector, ControlTarget};

use crate::liar::{Withhold, roster_serial};
use crate::trace::Trace;

/// The buffer of each simulated stream, one control frame and then some.
const STREAM_BUFFER: usize = 512 * 1024;
/// How many forged frames may wait for the newest stream; [`SimNet::inject`] refuses one more.
const INJECT_QUEUE: usize = 8;
/// WireGuard's `REKEY_TIMEOUT`, in milliseconds: no initiation goes out within it of the last, and one that
/// got no answer is sent again after it and a jitter ([R2] section 6).
pub(crate) const REKEY_TIMEOUT_MS: u64 = 5000;
/// The bound of that jitter, exclusive: a third of a second.
pub(crate) const REKEY_JITTER_MS: u64 = 334;

/// One attempt of the newcomer to open a stream, as the simulated network saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Attempt {
    /// When it started, in simulated milliseconds.
    pub(crate) at_ms: u64,
    /// The key the agent opened it for ([`ControlTarget::device_key`]).
    pub(crate) key: WgPublicKey,
    /// The key the newcomer's `wgm0` held when it started, or `None` when `wgm0` had no route for it.
    pub(crate) held: Option<WgPublicKey>,
    /// Where it came from and went to.
    pub(crate) source: Ipv6Addr,
    pub(crate) destination: SocketAddrV6,
    /// The kind of the hub's peer that let its SYN through, or `None` while nothing did.
    pub(crate) through: Option<PeerKind>,
    /// Whether a coordinator took it; `false` for a black hole or a refusal.
    pub(crate) served: bool,
}

/// What a peer of the hub's netmap stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerKind {
    Invite,
    Member,
}

impl PeerKind {
    fn of(kind: &str) -> Option<Self> {
        match kind {
            "invite" => Some(Self::Invite),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// The next `Ack` to the newcomer that the network loses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AckLoss {
    /// None.
    #[default]
    No,
    /// The `Ack` alone; the stream goes on.
    Alone,
    /// The `Ack`, and the stream ends there, both ways.
    AndEnd,
}

/// What the network does wrong now.
#[derive(Debug, Clone, Copy, Default)]
struct Faults {
    /// Everything the newcomer sends is lost.
    cut: bool,
    /// The next `Ack` to the newcomer.
    ack: AckLoss,
}

/// What the newcomer's network knows of the hub, taken from the hub's agent: where the newcomer's peer for
/// it must point.
#[derive(Debug, Clone)]
pub(crate) struct HubEnd {
    /// The hub agent's `agent.sock`, whose status shows its netmap and its coordinator stream.
    pub(crate) socket: PathBuf,
    /// The hub's mesh key, which holds its `wgm0`.
    pub(crate) key: WgPublicKey,
    /// The hub's `wgm0` endpoint on its LAN.
    pub(crate) endpoint: SocketAddr,
    /// The coordinator host's app address: the one destination the hub's device delivers to it.
    pub(crate) host: Ipv6Addr,
}

/// What the newcomer's network knows of the newcomer.
#[derive(Debug, Clone)]
pub(crate) struct NewcomerEnd {
    /// Its agent's `agent.sock`.
    pub(crate) socket: PathBuf,
    /// Its node id, whose peers on the hub the trace follows.
    pub(crate) node: NodeId,
    /// The invite's WireGuard key, which its bootstrap tunnel holds while the key in use is the invite's.
    pub(crate) invite_key: WgPublicKey,
}

/// The coordinator host's control listener, as the newcomer's connections find it.
#[derive(Debug, Clone, Default)]
enum Listener {
    /// No coordinator runs.
    #[default]
    Closed,
    /// A coordinator started again at the wall-clock second `since`: it holds a listener once the hub's
    /// agent has connected to it.
    Awaiting { ctx: ControlContext, since: u64 },
    /// The coordinator holds the listener, and serves its streams with this context.
    Held(ControlContext),
}

/// What the newcomer's `wgm0` does with a packet to the coordinator host.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    /// No route: no peer of `wgm0` holds the address, or `wgm0` does not carry the newcomer's own.
    Unreachable(String),
    /// It leaves under `key` through a peer that is the hub at its endpoint (`Ok`), or through one that is
    /// not, which nothing answers (`Err`, why).
    Leaves {
        key: WgPublicKey,
        hub: Result<(), String>,
    },
}

/// Both halves of the path, judged now.
#[derive(Debug, Clone)]
struct Judged {
    out: Out,
    /// The kind of the hub's peer that takes the packet, if one does.
    through: Option<PeerKind>,
}

impl Judged {
    /// The key the newcomer's `wgm0` holds and the hub's peer that takes its packets, when both halves let
    /// them through.
    fn open(&self) -> Option<(WgPublicKey, PeerKind)> {
        match (&self.out, self.through) {
            (Out::Leaves { key, hub: Ok(()) }, Some(kind)) => Some((*key, kind)),
            _ => None,
        }
    }
}

/// The newcomer's `wgm0` as WireGuard keeps it: the key it holds, its session with the hub, and its last
/// handshake initiation.
#[derive(Debug, Default)]
struct Tunnel {
    /// The key `wgm0` held at the last look.
    key: Option<WgPublicKey>,
    /// Whether a handshake the hub answered under that key made a session that still lasts.
    session: bool,
    /// When the last initiation went out and when the next may: [`initiation_at`].
    initiation: Option<(u64, u64)>,
}

/// When a packet that `wgm0` holds at `now_ms` without a session gets its handshake initiation, given the
/// last (`last`: when it went out, and when the kernel sends one again): at once if none went out in the
/// last [`REKEY_TIMEOUT_MS`], else at the next one, and never before now.
pub(crate) fn initiation_at(now_ms: u64, last: Option<(u64, u64)>) -> u64 {
    match last {
        Some((sent_ms, again_ms)) if now_ms < sent_ms + REKEY_TIMEOUT_MS => again_ms.max(now_ms),
        Some(_) | None => now_ms,
    }
}

/// The newcomer's connector: the simulated network to the coordinator host.
#[derive(Debug, Clone)]
pub(crate) struct SimNet {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    hub: HubEnd,
    newcomer: NewcomerEnd,
    /// The coordinator's listener.
    listener: Mutex<Listener>,
    trace: Trace,
    faults: Mutex<Faults>,
    attempts: Mutex<Vec<Attempt>>,
    /// The newcomer's `wgm0`.
    tunnel: Mutex<Tunnel>,
    /// What the newcomer's `wgm0` did with a packet at the last look its agent answered: the device as it
    /// stays while the agent restarts.
    device: Mutex<Option<Out>>,
    /// The jitter of the newcomer's handshake retransmissions.
    jitter: Random,
    /// How many streams were opened: each stream's events name its number, so that two streams that run at
    /// once are two observers of the trace.
    streams: AtomicU32,
    /// The hub's peers of the newcomer as the trace last showed them.
    seen: Mutex<String>,
    /// Where frames for the newcomer go into the newest stream, as if the coordinator sent them.
    inject: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    /// What the coordinator keeps from everyone.
    withhold: Withhold,
    /// The serial of every roster an `Update` from the coordinator brought the newcomer, in order.
    down: Mutex<Vec<u64>>,
}

/// Which way a relay carries bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Up,
    Down,
}

impl Way {
    const fn name(self) -> &'static str {
        match self {
            Self::Up => "box2 -> coord",
            Self::Down => "coord -> box2",
        }
    }
}

impl SimNet {
    /// The network between `newcomer` and `hub`, with `coordinator` serving its control streams if it
    /// runs, which then holds the listener the hub's agent handed it; `jitter` places the newcomer's
    /// handshake retransmissions; `withhold` says what the coordinator keeps from everyone.
    pub(crate) fn new(
        hub: HubEnd,
        newcomer: NewcomerEnd,
        coordinator: Option<ControlContext>,
        (jitter, withhold): (Random, Withhold),
        trace: &Trace,
    ) -> Self {
        let listener = coordinator.map_or(Listener::Closed, Listener::Held);
        Self {
            inner: Arc::new(Inner {
                hub,
                newcomer,
                listener: Mutex::new(listener),
                trace: trace.clone(),
                faults: Mutex::default(),
                attempts: Mutex::default(),
                tunnel: Mutex::default(),
                device: Mutex::default(),
                jitter,
                streams: AtomicU32::new(0),
                seen: Mutex::default(),
                inject: Mutex::default(),
                withhold,
                down: Mutex::default(),
            }),
        }
    }

    /// Whether the newcomer is cut off now ([`Self::cut`]).
    pub(crate) fn is_cut(&self) -> bool {
        self.faults().cut
    }

    /// The serial of every roster the coordinator's `Update`s brought the newcomer so far, in order.
    pub(crate) fn rosters_down(&self) -> Vec<u64> {
        self.inner.down.lock().unwrap().clone()
    }

    /// Refuses new streams from now on: the coordinator stopped. The context it held goes, so that its store
    /// can close.
    pub(crate) fn coordinator_stopped(&self) {
        drop(std::mem::take(&mut *self.inner.listener.lock().unwrap()));
    }

    /// The coordinator started again at the wall-clock second `since`, with `ctx`: it serves new streams once
    /// the hub's agent has connected to it, and refuses them before.
    pub(crate) fn coordinator_started(&self, ctx: ControlContext, since: u64) {
        *self.inner.listener.lock().unwrap() = Listener::Awaiting { ctx, since };
    }

    /// Partitions the newcomer from the hub, or heals the partition.
    pub(crate) fn cut(&self, cut: bool) {
        self.inner.faults.lock().unwrap().cut = cut;
        let what = if cut {
            "net: the newcomer is cut off"
        } else {
            "net: the newcomer is reachable again"
        };
        self.inner.trace.record(what);
    }

    /// Loses the next `Ack` the coordinator sends the newcomer, as `loss` says.
    pub(crate) fn lose_next_ack(&self, loss: AckLoss) {
        self.inner.faults.lock().unwrap().ack = loss;
    }

    /// Writes `frame`, a whole frame, to the newcomer on its newest stream, as if the coordinator sent it.
    /// `false` when no stream runs, or [`INJECT_QUEUE`] frames wait already.
    pub(crate) fn inject(&self, frame: Vec<u8>) -> bool {
        self.inner
            .inject
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|inject| inject.try_send(frame).is_ok())
    }

    /// Every attempt so far.
    pub(crate) fn attempts(&self) -> Vec<Attempt> {
        self.inner.attempts.lock().unwrap().clone()
    }

    fn faults(&self) -> Faults {
        *self.inner.faults.lock().unwrap()
    }

    /// Which of the newcomer's keys `key` is, for the trace, which names no key.
    fn key_name(&self, key: WgPublicKey) -> &'static str {
        if key == self.inner.newcomer.invite_key {
            "invite"
        } else {
            "mesh"
        }
    }

    /// Both halves of the path of `target`'s packets now. Records how the hub's netmap shows the newcomer
    /// when that changed.
    async fn judge(&self, target: &ControlTarget) -> Judged {
        let out = self.out(target).await;
        let key = match &out {
            Out::Leaves { key, .. } => *key,
            Out::Unreachable(_) => return Judged { out, through: None },
        };
        let through = self.hub_takes(target, key).await;
        Judged { out, through }
    }

    /// What the newcomer's `wgm0` does with a packet of `target` now, as its agent's status shows the device,
    /// or as it last showed it while the agent does not answer.
    async fn out(&self, target: &ControlTarget) -> Out {
        let Ok(status) = wgmesh::status::fetch(&self.inner.newcomer.socket).await else {
            let device = self.inner.device.lock().unwrap().clone();
            return device.unwrap_or_else(|| Out::Unreachable("wgm0 was never configured".to_owned()));
        };
        let out = out_of(&status, &self.inner.hub, self.inner.newcomer.invite_key, target);
        *self.inner.device.lock().unwrap() = Some(out.clone());
        out
    }

    /// The kind of the hub's peer on `wgm0` that holds `key` and whose allowed addresses hold `target`'s
    /// source: what lets a packet of the newcomer's `wgm0` under `key` through the hub's device, now. Nothing
    /// crosses a partition, or to another address than the coordinator host's.
    async fn hub_takes(&self, target: &ControlTarget, key: WgPublicKey) -> Option<PeerKind> {
        if target.destination().ip() != &self.inner.hub.host || self.faults().cut {
            return None;
        }
        let status = match wgmesh::status::fetch(&self.inner.hub.socket).await {
            Ok(status) => status,
            Err(error) => {
                self.inner
                    .trace
                    .record(format!("net: the hub's status is unreadable: {error:#}"));
                return None;
            }
        };
        let peers = status["netmap"]["peers"].as_array().cloned().unwrap_or_default();
        self.note_hub(&peers);
        let key = key.to_string();
        peers
            .iter()
            .find(|peer| {
                peer["device"] == "wgm0"
                    && peer["key"].as_str() == Some(key.as_str())
                    && peer["allowed_ips"]
                        .as_array()
                        .is_some_and(|allowed| allowed.iter().any(|ips| holds(ips, target.source())))
            })
            .and_then(|peer| PeerKind::of(peer["kind"].as_str()?))
    }

    /// Writes the hub's peers of the newcomer to the trace, when they changed.
    fn note_hub(&self, peers: &[Value]) {
        let node = u64::from(u16::from(self.inner.newcomer.node));
        let mut kinds: Vec<&str> = peers
            .iter()
            .filter(|peer| peer["node_id"].as_u64() == Some(node))
            .map(|peer| peer["kind"].as_str().unwrap_or("?"))
            .collect();
        kinds.sort_unstable();
        let now = if kinds.is_empty() {
            format!("hub: no peer for node {node}")
        } else {
            format!("hub: node {node} is a peer as {}", kinds.join(" and "))
        };
        let mut seen = self.inner.seen.lock().unwrap();
        if *seen != now {
            self.inner.trace.record(now.clone());
            *seen = now;
        }
    }

    /// Takes note of the key the newcomer's `wgm0` holds now: a switch ends the session and the rate limit
    /// of initiations.
    fn hold(&self, key: WgPublicKey) {
        let mut tunnel = self.inner.tunnel.lock().unwrap();
        if tunnel.key != Some(key) {
            let had = tunnel.key.is_some();
            *tunnel = Tunnel {
                key: Some(key),
                ..Tunnel::default()
            };
            drop(tunnel);
            if had {
                self.inner.trace.record(format!(
                    "box2 wgm0: switches to its {} key: no session",
                    self.key_name(key)
                ));
            }
        }
    }

    /// Whether a packet of a stream opened under `key`, judged `judged`, crosses on a session now. It does
    /// not once `wgm0` holds another key: [`Self::hold`] ends that session when the next attempt sees the
    /// switch. A session under `key` that the hub no longer takes ends here.
    fn on_session(&self, judged: &Judged, key: WgPublicKey) -> bool {
        let Out::Leaves { key: held, hub } = &judged.out else {
            return false;
        };
        let mut tunnel = self.inner.tunnel.lock().unwrap();
        if *held != key || !tunnel.session || tunnel.key != Some(key) {
            return false;
        }
        if hub.is_ok() && judged.through.is_some() {
            return true;
        }
        tunnel.session = false;
        drop(tunnel);
        self.inner
            .trace
            .record("box2 wgm0: the session with the hub is gone: the hub takes its key no more");
        false
    }

    /// A retransmission's jitter, in milliseconds.
    fn jitter_ms(&self) -> u64 {
        let mut bytes = [0_u8; 2];
        self.inner.jitter.fill(&mut bytes, "a jitter").unwrap();
        u64::from(u16::from_be_bytes(bytes)) % REKEY_JITTER_MS
    }

    /// Waits until a session carries `target`'s SYN, which `wgm0` holds meanwhile: the key of the session
    /// and the hub's peer that took it. Pending for good while nothing answers; the agent's connect time-out
    /// ends the wait.
    async fn session(&self, target: &ControlTarget, mut judged: Judged) -> (WgPublicKey, PeerKind) {
        loop {
            if let Out::Leaves { key, .. } = &judged.out {
                self.hold(*key);
                if self.on_session(&judged, *key)
                    && let Some(open) = judged.open()
                {
                    return open;
                }
            }
            let Out::Leaves { key, .. } = judged.out else {
                // No route any more: nothing goes out until `wgm0` has one again.
                tokio::time::sleep(Duration::from_millis(REKEY_TIMEOUT_MS)).await;
                judged = self.judge(target).await;
                continue;
            };
            let now = self.inner.trace.now_ms();
            let last = self.inner.tunnel.lock().unwrap().initiation;
            let at = initiation_at(now, last);
            if at > now {
                tokio::time::sleep(Duration::from_millis(at - now)).await;
                judged = self.judge(target).await;
                continue;
            }
            let answered = judged.open().is_some_and(|(held, _)| held == key);
            let again = now + REKEY_TIMEOUT_MS + self.jitter_ms();
            {
                let mut tunnel = self.inner.tunnel.lock().unwrap();
                tunnel.session = answered;
                tunnel.initiation = Some((now, if answered { now + REKEY_TIMEOUT_MS } else { again }));
            }
            let answer = if answered {
                "the hub answers: a session"
            } else {
                "no answer"
            };
            self.inner.trace.record(format!(
                "box2 wgm0: a handshake initiation under its {} key: {answer}",
                self.key_name(key)
            ));
            if let Some(open) = judged.open().filter(|_| answered) {
                return open;
            }
            tokio::time::sleep(Duration::from_millis(again - now)).await;
            judged = self.judge(target).await;
        }
    }

    /// The context of the coordinator that holds the listener now, or why a connection is refused. A
    /// coordinator that started again holds it once the hub's status shows its agent connected to it.
    async fn listening(&self) -> Result<ControlContext, &'static str> {
        let listener = self.inner.listener.lock().unwrap().clone();
        match listener {
            Listener::Closed => Err("no coordinator listens"),
            Listener::Held(ctx) => Ok(ctx),
            Listener::Awaiting { ctx, since } => {
                let status = wgmesh::status::fetch(&self.inner.hub.socket).await.ok();
                let coordinator = status.as_ref().map(|status| &status["coordinator"]);
                let back = coordinator.is_some_and(|coordinator| {
                    coordinator["connected"] == true
                        && coordinator["connected_at"].as_u64().is_some_and(|at| at >= since)
                });
                if !back {
                    return Err("the restarted coordinator holds no listener yet");
                }
                let mut held = self.inner.listener.lock().unwrap();
                if matches!(&*held, Listener::Awaiting { since: started, .. } if *started == since) {
                    *held = Listener::Held(ctx.clone());
                    drop(held);
                    let what = "net: box2 finds a listener: the hub's agent is on the restarted coordinator";
                    self.inner.trace.record(what);
                }
                Ok(ctx)
            }
        }
    }

    /// A frame of the newcomer's as the coordinator gets it: an `Update` without the rosters the coordinator
    /// withholds, or nothing once none of it is left; and what the trace says of that. Every other frame
    /// as it is.
    fn withheld(&self, body: Vec<u8>) -> (Option<Vec<u8>>, String) {
        let Ok(Msg::Update(mut update)) = decode_envelope(&body) else {
            return (Some(body), String::new());
        };
        let withheld = self.inner.withhold.strip(&mut update);
        if withheld.is_empty() {
            return (Some(body), String::new());
        }
        if update.roster_path.is_empty() && update.records.is_empty() && update.freshness.is_empty() {
            let note = format!(" (the coordinator withholds roster(s) {withheld:?}, and nothing is left)");
            return (None, note);
        }
        let mut bytes = Vec::new();
        let envelope = wgmesh_proto::wire::Envelope::from(Msg::Update(update));
        wgmesh_proto::frame::encode(&envelope, &mut bytes).unwrap();
        // The frame without its length prefix.
        let body = bytes.split_off(4);
        (
            Some(body),
            format!(" (the coordinator withholds roster(s) {withheld:?})"),
        )
    }

    /// Notes the rosters an `Update` of the coordinator's brings the newcomer.
    fn note_down(&self, body: &[u8]) {
        if let Ok(Msg::Update(update)) = decode_envelope(body) {
            let mut down = self.inner.down.lock().unwrap();
            down.extend(update.roster_path.iter().map(roster_serial));
        }
    }

    /// Relays one way of a stream, opened on a session under `key`, until its sender closes it: each chunk's
    /// whole frames cross if both halves let them through on that session now, and are lost otherwise, as
    /// they are once `wgm0` holds another key; on the way down, frames handed to `inject` cross too. Gives
    /// back the receiving end, which must stay open while the other way runs: dropping it would close the
    /// stream, which a lost FIN does not.
    async fn relay(
        self,
        mut from: ReadHalf<DuplexStream>,
        mut to: WriteHalf<DuplexStream>,
        (target, key): (ControlTarget, WgPublicKey),
        (way, stream): (Way, u32),
        mut inject: Option<mpsc::Receiver<Vec<u8>>>,
    ) -> WriteHalf<DuplexStream> {
        let mut buffer = vec![0_u8; STREAM_BUFFER];
        let mut frames = FrameDecoder::new();
        let direction = format!("{} #{stream}", way.name());
        loop {
            let read = tokio::select! {
                // One order, so that two runs of a seed take the same branch.
                biased;
                read = from.read(&mut buffer) => read.unwrap_or(0),
                Some(frame) = next(&mut inject) => {
                    let names = frame_names(&mut FrameDecoder::new(), &frame).join(", ");
                    self.inner.trace.record(format!("{direction}: {names} (forged)"));
                    if to.write_all(&frame).await.is_err() {
                        return to;
                    }
                    continue;
                }
            };
            let judged = self.judge(&target).await;
            let through = self.on_session(&judged, key);
            let lost = if through {
                ""
            } else {
                " (lost: no path through both tunnels)"
            };
            if read == 0 {
                self.inner
                    .trace
                    .record(format!("{direction}: end of stream{lost}"));
                if through {
                    let _ = to.shutdown().await;
                }
                return to;
            }
            let mut input = &buffer[..read];
            let mut bodies = Vec::new();
            while let Ok(Some(body)) = frames.next_frame(&mut input) {
                bodies.push(body);
            }
            for body in bodies {
                let name = decode_envelope(&body).map_or("an undecodable frame", |msg| name(&msg));
                let (body, withheld) = match way {
                    Way::Up => self.withheld(body),
                    Way::Down => {
                        if through {
                            self.note_down(&body);
                        }
                        (Some(body), String::new())
                    }
                };
                let Some(body) = body else {
                    self.inner
                        .trace
                        .record(format!("{direction}: {name}{withheld}{lost}"));
                    continue;
                };
                if way == Way::Down && name == "Ack" && through {
                    let fault = std::mem::take(&mut self.inner.faults.lock().unwrap().ack);
                    match fault {
                        AckLoss::No => {}
                        AckLoss::Alone => {
                            self.inner
                                .trace
                                .record(format!("{direction}: Ack (lost: the network drops it)"));
                            continue;
                        }
                        AckLoss::AndEnd => {
                            self.inner.trace.record(format!(
                                "{direction}: Ack (lost: the network drops it and the stream with it)"
                            ));
                            let _ = to.shutdown().await;
                            return to;
                        }
                    }
                }
                self.inner
                    .trace
                    .record(format!("{direction}: {name}{withheld}{lost}"));
                if through {
                    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
                    if to.write_all(&len).await.is_err() || to.write_all(&body).await.is_err() {
                        return to;
                    }
                }
            }
        }
    }
}

/// What the newcomer's `wgm0` does with a packet of `target`, by the newcomer's `status`: the key it holds
/// (the mesh key with a netmap, the bootstrap tunnel's key in use without one), whether it carries the
/// newcomer's own address, and the peer whose allowed addresses hold the destination, which must be `hub`'s
/// key at its endpoint. A member keeps the bootstrap peer beside its netmap until the join is over (ISSUES
/// #43); WireGuard has one peer per key, so either view of the hub's peer must point at the hub.
fn out_of(status: &Value, hub: &HubEnd, invite_key: WgPublicKey, target: &ControlTarget) -> Out {
    let built = status["netmap"]["built"] == true;
    let bootstrap = &status["bootstrap"];
    let mesh_key: Option<WgPublicKey> = status["node"]["mesh_key"]
        .as_str()
        .and_then(|key| key.parse().ok());
    let Some(mesh_key) = mesh_key else {
        return Out::Unreachable("the status shows no mesh key".to_owned());
    };
    let key = if built {
        mesh_key
    } else if bootstrap.is_null() {
        return Out::Unreachable("wgm0 holds neither a netmap nor the bootstrap tunnel".to_owned());
    } else {
        match bootstrap["key_in_use"].as_str() {
            Some("invite") => invite_key,
            Some("mesh") => mesh_key,
            other => return Out::Unreachable(format!("the bootstrap tunnel holds the key {other:?}")),
        }
    };
    let destination = *target.destination().ip();
    let source = target.source().to_string();
    if !built && bootstrap["address"].as_str() != Some(source.as_str()) {
        return Out::Unreachable("wgm0 does not carry the newcomer's app address".to_owned());
    }
    // The peers of wgm0 for the destination, with the endpoint each would create the peer at.
    let mut peers: Vec<(&Value, &Value)> = Vec::new();
    if built {
        let netmap = status["netmap"]["peers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        peers.extend(
            netmap
                .iter()
                .filter(|peer| peer["device"] == "wgm0" && holds_any(&peer["allowed_ips"], destination))
                .map(|peer| (&peer["key"], &peer["first_endpoint"])),
        );
    }
    if !bootstrap.is_null() && holds_any(&bootstrap["peer"]["allowed_ips"], destination) {
        peers.push((&bootstrap["peer"]["key"], &bootstrap["peer"]["endpoint"]));
    }
    if peers.is_empty() {
        return Out::Unreachable("no peer of wgm0 holds the coordinator host's address".to_owned());
    }
    let hub_key = hub.key.to_string();
    let endpoint = hub.endpoint.to_string();
    // The bootstrap peer, if there is one, created the peer, and so set its endpoint.
    let created = peers.last().map(|(_, endpoint)| endpoint.as_str());
    let to_hub = if peers
        .iter()
        .any(|(key, _)| key.as_str() != Some(hub_key.as_str()))
    {
        Err("a peer with another key than the hub's holds its address".to_owned())
    } else if created.flatten() != Some(endpoint.as_str()) {
        Err(format!(
            "the hub's peer points at {created:?}, not the hub's {endpoint}"
        ))
    } else {
        Ok(())
    };
    Out::Leaves { key, hub: to_hub }
}

/// The next frame handed to `inject`, or never.
async fn next(inject: &mut Option<mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match inject {
        Some(inject) => inject.recv().await,
        None => std::future::pending().await,
    }
}

impl Connector for SimNet {
    type Stream = DuplexStream;

    fn connect(
        &self,
        target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        let (net, target) = (self.clone(), *target);
        async move {
            let at_ms = net.inner.trace.now_ms();
            let judged = net.judge(&target).await;
            let held = match &judged.out {
                Out::Leaves { key, .. } => Some(*key),
                Out::Unreachable(_) => None,
            };
            let index = {
                let mut attempts = net.inner.attempts.lock().unwrap();
                attempts.push(Attempt {
                    at_ms,
                    key: target.device_key(),
                    held,
                    source: target.source(),
                    destination: target.destination(),
                    through: None,
                    served: false,
                });
                attempts.len() - 1
            };
            if let Out::Unreachable(why) = &judged.out {
                net.inner
                    .trace
                    .record(format!("net: box2 connects: network unreachable, {why}"));
                return Err(io::Error::from(io::ErrorKind::NetworkUnreachable));
            }
            if held != Some(target.device_key()) {
                net.inner.trace.record(format!(
                    "net: box2 connects with its {} key while its wgm0 holds another",
                    net.key_name(target.device_key())
                ));
            }
            let (key, kind) = net.session(&target, judged).await;
            net.inner.attempts.lock().unwrap()[index].through = Some(kind);
            let coordinator = match net.listening().await {
                Ok(coordinator) => coordinator,
                Err(why) => {
                    net.inner.trace.record(format!(
                        "net: box2 connects through the hub's {kind:?} peer: refused, {why}"
                    ));
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                }
            };
            net.inner.attempts.lock().unwrap()[index].served = true;
            let stream = net.inner.streams.fetch_add(1, Ordering::Relaxed) + 1;
            net.inner.trace.record(format!(
                "net: box2 connects through the hub's {kind:?} peer: stream #{stream}"
            ));
            let (client, near) = tokio::io::duplex(STREAM_BUFFER);
            let (far, server) = tokio::io::duplex(STREAM_BUFFER);
            // The coordinator takes the stream from the newcomer's app address (section 4.2).
            let peer = SocketAddr::new(IpAddr::V6(target.source()), target.destination().port());
            let trace = net.inner.trace.clone();
            tokio::spawn(async move {
                let end = control::serve(server, peer, coordinator).await;
                let end = match end {
                    Ok((end, _)) => format!("{end:?}"),
                    Err(error) => format!("{}", wgmesh_coord::chain(&error)),
                };
                trace.record(format!("coord #{stream}: the stream from box2 ended: {end}"));
            });
            let (inject, injected) = mpsc::channel(INJECT_QUEUE);
            *net.inner.inject.lock().unwrap() = Some(inject);
            tokio::spawn(async move {
                let (from_box2, to_box2) = tokio::io::split(near);
                let (from_coord, to_coord) = tokio::io::split(far);
                let up = net
                    .clone()
                    .relay(from_box2, to_coord, (target, key), (Way::Up, stream), None);
                let down = net.relay(
                    from_coord,
                    to_box2,
                    (target, key),
                    (Way::Down, stream),
                    Some(injected),
                );
                // Both ends stay open until both ways are over.
                drop(tokio::join!(up, down));
            });
            Ok(client)
        }
    }
}

/// The names of the frames that complete in `chunk`.
fn frame_names(frames: &mut FrameDecoder, chunk: &[u8]) -> Vec<&'static str> {
    let mut input = chunk;
    let mut names = Vec::new();
    while let Ok(Some(body)) = frames.next_frame(&mut input) {
        names.push(decode_envelope(&body).map_or("an undecodable frame", |msg| name(&msg)));
    }
    names
}

/// The name of a message.
pub(crate) fn name(msg: &Msg) -> &'static str {
    match msg {
        Msg::Hello(_) => "Hello",
        Msg::Challenge(_) => "Challenge",
        Msg::Auth(_) => "Auth",
        Msg::Update(_) => "Update",
        Msg::Enrol(_) => "Enrol",
        Msg::PublishRecord(_) => "PublishRecord",
        Msg::SubmitRoster(_) => "SubmitRoster",
        Msg::Ack(_) => "Ack",
        Msg::Conflict(_) => "Conflict",
        Msg::Ping(_) => "Ping",
        Msg::Pong(_) => "Pong",
        Msg::Notice(_) => "Notice",
        Msg::Init(_) => "Init",
        Msg::ControlListener(_) => "ControlListener",
    }
}

/// Whether one of the prefixes `allowed` (a list of `address/length`, as the status writes them) holds
/// `address`.
fn holds_any(allowed: &Value, address: Ipv6Addr) -> bool {
    allowed
        .as_array()
        .is_some_and(|allowed| allowed.iter().any(|ips| holds(ips, address)))
}

/// Whether the prefix `ips` (`address/length`, as the status writes it) holds `address`.
pub(crate) fn holds(ips: &Value, address: Ipv6Addr) -> bool {
    let Some((network, length)) = ips.as_str().and_then(|ips| ips.split_once('/')) else {
        return false;
    };
    let (Ok(network), Ok(length)) = (network.parse::<Ipv6Addr>(), length.parse::<u32>()) else {
        return false;
    };
    if length > 128 {
        return false;
    }
    let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
    u128::from(network) & mask == u128::from(address) & mask
}

/// The hub's connector: the coordinator host opens no TCP control stream, and the simulation gives it no
/// network to open one on. Every attempt is refused and written to the trace, which the test checks is free
/// of them; no attempt can reach a device of the machine the test runs on.
#[derive(Debug, Clone)]
pub(crate) struct NoNet(pub(crate) Trace);

impl Connector for NoNet {
    type Stream = DuplexStream;

    fn connect(
        &self,
        _target: &ControlTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        self.0.record("net: the hub tried to open a control stream");
        std::future::ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
    }
}

/// The pacing of initiations, which the scenarios meet only where a back-off puts it.
#[test]
fn an_initiation_waits_for_the_last_to_be_sent_again_within_five_seconds() {
    // None before: at once.
    assert_eq!(initiation_at(1_000, None), 1_000);
    // One 2 s ago, sent again 5.2 s after it: then, not before.
    assert_eq!(initiation_at(3_000, Some((1_000, 6_200))), 6_200);
    // 5 s after the last, the rate limit lets a new packet initiate at once, before the retransmission.
    assert_eq!(initiation_at(6_000, Some((1_000, 6_200))), 6_000);
    assert_eq!(initiation_at(9_000, Some((1_000, 6_200))), 9_000);
    // After an answered one (no retransmission: its next is 5 s on), a lost session waits for the limit.
    assert_eq!(initiation_at(2_000, Some((1_000, 6_000))), 6_000);
    // So an attempt's 10 s hold at most two initiations: at 0 and at 5 s and a jitter.
    let first = initiation_at(0, None);
    let second = initiation_at(
        first + 1,
        Some((first, first + REKEY_TIMEOUT_MS + REKEY_JITTER_MS - 1)),
    );
    let third = initiation_at(second + 1, Some((second, second + REKEY_TIMEOUT_MS)));
    assert!(second < 10_000 && third >= 10_000, "{second} {third}");
}
