//! The simulated network between the agents' peer transports (DESIGN.md sections 4.3, 10.3 and 13.4,
//! decision-log rows 129 to 131): each agent's in-band socket on `[app]:8766`, its sync listener on
//! `[app]:sync_port`, and the sync streams one agent opens to the other's, all in process. No kernel socket
//! is bound: datagrams cross channels and streams cross `tokio::io::duplex`.
//!
//! Like the control streams of [`crate::net`], everything crosses `wgm0` on both sides, so the simulation
//! judges every datagram and every chunk of a stream when it crosses, by the plans the two agents show in
//! their status: the sender's `wgm0` needs a peer under the receiver's mesh key whose allowed addresses hold
//! the destination, and the receiver's `wgm0` a peer under the sender's mesh key whose allowed addresses
//! hold the source. What fails either half is lost, as WireGuard drops it without an answer: a datagram is
//! gone, a connection's SYN is never answered (the agent's 10 s connect time-out ends the attempt), and a
//! chunk of an open stream is not delivered. A partition of the newcomer ([`crate::net::SimNet::cut`])
//! loses everything to and from it. A connection whose path is open but finds no listener is refused, as
//! the receiver's kernel answers it with a reset. WireGuard's handshake pacing is not modelled for this
//! traffic: a path that both plans open carries it at once. The hosts' filters are not modelled either;
//! the agent takes a datagram only from a member's app address and port 8766, which this network keeps, and
//! the namespace rigs run the real tables.
//!
//! The trace names serials and node names, never keys or hashes: `udp hub -> box2: Head 5`, then for a sync
//! stream `sync box2 #1: connects to hub` and each frame with the serials of the rosters it carries. Each
//! line's observer (the text before its first `:`) is one task, so two runs of a seed agree on the order.
//! [`SimPeers::forge_head`] puts a `Head` of the test's own on the wire as if an agent sent it.
//! [`SimPeers::hold`] delays every datagram to one host until [`SimPeers::release`], as `device add` needs.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use wgmesh_proto::frame::{FrameDecoder, decode_envelope};
use wgmesh_proto::inband::{self, InBand};
use wgmesh_proto::wire::envelope::Msg;
use wgmesh_proto::{RosterHash, Serial, WallTime};
use wgmeshd::{InBandSocket, PeerNet, SyncListener, SyncTarget};

use crate::liar::roster_serial;
use crate::net::{SimNet, holds, name};
use crate::trace::Trace;

/// The buffer of each simulated sync stream.
const STREAM_BUFFER: usize = 512 * 1024;
/// How many datagrams may wait at a socket, either way; one more is lost, as on the wire.
const DATAGRAM_QUEUE: usize = 256;
/// How many connections may wait at a listener; one more is refused.
const ACCEPT_QUEUE: usize = 16;

/// A datagram on its way: its bytes, where it goes, and whether the test forged it.
type Outgoing = (Vec<u8>, SocketAddrV6, bool);
/// A datagram that arrived: its bytes and its source.
type Datagram = (Vec<u8>, SocketAddrV6);

/// One host of the network, as its agent's transports know it.
#[derive(Debug, Clone)]
struct Side {
    /// The name the trace gives it.
    name: &'static str,
    /// Its agent's `agent.sock`, whose status shows its plan of `wgm0`.
    socket: PathBuf,
    /// How many sync streams it opened, which numbers them in the trace.
    streams: Arc<AtomicU32>,
}

/// A bound in-band socket, as the network finds it.
#[derive(Debug, Clone)]
struct Bound {
    side: Side,
    /// Which bind it is, so that the socket of an earlier one does not unregister a later.
    id: u64,
    /// Where its datagrams arrive.
    inbox: mpsc::Sender<Datagram>,
    /// Where its datagrams leave, through the relay that judges them.
    outbox: mpsc::Sender<Outgoing>,
}

/// A listening sync port, as the network finds it.
#[derive(Debug, Clone)]
struct Listening {
    side: Side,
    id: u64,
    accept: mpsc::Sender<(DuplexStream, SocketAddrV6)>,
}

/// One sync stream as the network saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    /// When it was asked for, in simulated milliseconds.
    pub(crate) at_ms: u64,
    /// Who opened it, and to whom.
    pub(crate) client: &'static str,
    pub(crate) server: String,
    /// Whether a listener took it.
    pub(crate) served: bool,
}

#[derive(Debug, Default)]
struct Registry {
    sockets: BTreeMap<SocketAddrV6, Bound>,
    listeners: BTreeMap<SocketAddrV6, Listening>,
    /// The name of each app address that was ever bound, for the trace.
    names: BTreeMap<Ipv6Addr, &'static str>,
    next_id: u64,
    next_port: u16,
    opened: Vec<Opened>,
    /// The serials of the rosters each sync stream's `Update`s carried: from, to, serial.
    carried: Vec<(&'static str, String, u64)>,
    /// The app address whose datagrams wait in `parked` until [`SimPeers::release`] ([`SimPeers::hold`]).
    held: Option<Ipv6Addr>,
    /// The datagrams held on their way: the sending side, its socket, the destination, the bytes, forged.
    parked: Vec<(Side, SocketAddrV6, SocketAddrV6, Vec<u8>, bool)>,
}

/// The agents' peer network, shared by every host; each agent holds a handle of its own side
/// ([`SimPeers::side`]).
#[derive(Debug, Clone)]
pub(crate) struct SimPeers {
    inner: Arc<Inner>,
    me: Option<Side>,
}

#[derive(Debug)]
struct Inner {
    trace: Trace,
    registry: Mutex<Registry>,
    /// The newcomer's network, whose partition this one honours.
    net: Mutex<Option<SimNet>>,
}

impl SimPeers {
    /// The network, without hosts yet.
    pub(crate) fn new(trace: &Trace) -> Self {
        Self {
            inner: Arc::new(Inner {
                trace: trace.clone(),
                registry: Mutex::default(),
                net: Mutex::default(),
            }),
            me: None,
        }
    }

    /// The handle of the host `name`, whose agent answers at `socket`: what that agent is given.
    pub(crate) fn side(&self, name: &'static str, socket: PathBuf) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            me: Some(Side {
                name,
                socket,
                streams: Arc::default(),
            }),
        }
    }

    /// Honours the partition of the newcomer's network from now on.
    pub(crate) fn attach(&self, net: &SimNet) {
        *self.inner.net.lock().unwrap() = Some(net.clone());
    }

    fn me(&self) -> &Side {
        self.me.as_ref().expect("a host's handle")
    }

    fn with<T>(&self, f: impl FnOnce(&mut Registry) -> T) -> T {
        f(&mut self.inner.registry.lock().unwrap())
    }

    /// Every sync stream asked for so far.
    pub(crate) fn opened(&self) -> Vec<Opened> {
        self.with(|registry| registry.opened.clone())
    }

    /// Every roster a sync stream's `Update` carried so far: from, to, serial.
    pub(crate) fn carried(&self) -> Vec<(&'static str, String, u64)> {
        self.with(|registry| registry.carried.clone())
    }

    /// Puts a `Head` of `serial`, with a hash of no roster, on the wire from the socket bound at `from` to
    /// `to`, as if the agent of `from` sent it: the relay of that socket judges it as it judges the agent's
    /// own. `false` when nothing is bound at `from`.
    pub(crate) fn forge_head(&self, from: SocketAddrV6, to: SocketAddrV6, serial: u64) -> bool {
        let head = InBand::Head {
            serial: Serial::from(serial),
            roster_hash: RosterHash::from_bytes([0x99; 32]),
            fresh_time: WallTime::from(0),
        };
        let mut datagram = Vec::new();
        inband::encode(&head, &mut datagram).unwrap();
        let outbox = self.with(|registry| registry.sockets.get(&from).map(|bound| bound.outbox.clone()));
        outbox.is_some_and(|outbox| outbox.try_send((datagram, to, true)).is_ok())
    }

    /// Holds every datagram to the app address `to` from now on, until [`Self::release`]: the wire delays
    /// them, and none is lost. A scenario holds box2's datagrams while `device add` runs, which hands the
    /// agent a preshared key that it writes on a blocking thread: beside that write, whether box2 takes the
    /// new roster from the hub's `Head` and a sync or from the coordinator would follow real time, and two
    /// runs of one seed would part. Held, box2 takes it from the coordinator alone.
    pub(crate) fn hold(&self, to: Ipv6Addr) {
        self.with(|registry| registry.held = Some(to));
    }

    /// Ends [`Self::hold`]: each held datagram crosses now, in the order it was sent, judged as it crosses.
    pub(crate) async fn release(&self) {
        let parked = self.with(|registry| {
            registry.held = None;
            std::mem::take(&mut registry.parked)
        });
        for (side, at, to, datagram, forged) in parked {
            deliver(self, &side, at, to, datagram, forged).await;
        }
    }

    /// The name of the host at `addr`, or its node id when none was ever bound there.
    fn name_of(&self, addr: Ipv6Addr) -> String {
        self.with(|registry| registry.names.get(&addr).map(|name| (*name).to_owned()))
            .unwrap_or_else(|| format!("node {}", addr.segments()[7]))
    }

    /// Whether a packet from `from` (of `sender`) to `to` (of `receiver`) crosses both `wgm0`s now, or why
    /// not.
    async fn path(
        &self,
        (sender, from): (&Side, Ipv6Addr),
        (receiver, to): (&Side, Ipv6Addr),
    ) -> Result<(), String> {
        let cut = self
            .inner
            .net
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(SimNet::is_cut);
        if cut {
            return Err("the newcomer is cut off".to_owned());
        }
        let (Ok(sent), Ok(got)) = (
            wgmesh::status::fetch(&sender.socket).await,
            wgmesh::status::fetch(&receiver.socket).await,
        ) else {
            return Err("an agent does not answer".to_owned());
        };
        let key = |status: &Value| status["node"]["mesh_key"].as_str().map(str::to_owned);
        let (Some(sender_key), Some(receiver_key)) = (key(&sent), key(&got)) else {
            return Err("an agent shows no mesh key".to_owned());
        };
        if !routes(&sent, &receiver_key, to) {
            return Err(format!(
                "{}'s wgm0 has no peer of {} for the address",
                sender.name, receiver.name
            ));
        }
        if !routes(&got, &sender_key, from) {
            return Err(format!(
                "{}'s wgm0 takes nothing from {} at the address",
                receiver.name, sender.name
            ));
        }
        Ok(())
    }
}

/// Whether the plan of `wgm0` in `status` has a peer under `key` whose allowed addresses hold `addr`.
fn routes(status: &Value, key: &str, addr: Ipv6Addr) -> bool {
    status["netmap"]["built"] == true
        && status["netmap"]["peers"].as_array().is_some_and(|peers| {
            peers.iter().any(|peer| {
                peer["device"] == "wgm0"
                    && peer["key"].as_str() == Some(key)
                    && peer["allowed_ips"]
                        .as_array()
                        .is_some_and(|allowed| allowed.iter().any(|ips| holds(ips, addr)))
            })
        })
}

/// What a datagram says, for the trace: a `Head` with its serial, else its type.
fn datagram_name(bytes: &[u8]) -> String {
    match inband::decode(bytes) {
        Ok(InBand::Head { serial, .. }) => format!("Head {serial}"),
        Ok(other) => format!("{:?}", other.kind()),
        Err(_) => "an undecodable datagram".to_owned(),
    }
}

/// Carries the datagrams one socket sends, in order, until the socket is gone: each is judged when it
/// crosses and delivered to the socket bound at its destination, or lost.
async fn relay_datagrams(net: SimPeers, side: Side, at: SocketAddrV6, mut outbox: mpsc::Receiver<Outgoing>) {
    while let Some((datagram, to, forged)) = outbox.recv().await {
        let held = net.with(|registry| {
            let held = registry.held == Some(*to.ip());
            if held {
                registry
                    .parked
                    .push((side.clone(), at, to, datagram.clone(), forged));
            }
            held
        });
        if held {
            let line = udp_line(&net, &side, to, &datagram, forged);
            net.inner.trace.record(format!("{line} (held)"));
            continue;
        }
        deliver(&net, &side, at, to, datagram, forged).await;
    }
}

/// The trace line of a datagram from `side` to `to`.
fn udp_line(net: &SimPeers, side: &Side, to: SocketAddrV6, datagram: &[u8], forged: bool) -> String {
    let what = datagram_name(datagram);
    let to_name = net.name_of(*to.ip());
    let forged = if forged { " (forged)" } else { "" };
    format!("udp {} -> {to_name}: {what}{forged}", side.name)
}

/// Judges one datagram as it crosses and delivers it to the socket bound at `to`, or loses it.
async fn deliver(
    net: &SimPeers,
    side: &Side,
    at: SocketAddrV6,
    to: SocketAddrV6,
    datagram: Vec<u8>,
    forged: bool,
) {
    let line = udp_line(net, side, to, &datagram, forged);
    let receiver = net.with(|registry| registry.sockets.get(&to).cloned());
    let Some(receiver) = receiver else {
        net.inner.trace.record(format!("{line} (lost: no socket there)"));
        return;
    };
    match net.path((side, *at.ip()), (&receiver.side, *to.ip())).await {
        Ok(()) => {
            net.inner.trace.record(line);
            // A full queue loses the datagram, as the wire may.
            let _ = receiver.inbox.try_send((datagram, at));
        }
        Err(why) => net.inner.trace.record(format!("{line} (lost: {why})")),
    }
}

/// An in-band socket of the network.
#[derive(Debug)]
pub(crate) struct SimSocket {
    at: SocketAddrV6,
    id: u64,
    inbox: mpsc::Receiver<Datagram>,
    outbox: mpsc::Sender<Outgoing>,
    net: SimPeers,
}

impl Drop for SimSocket {
    fn drop(&mut self) {
        let (at, id) = (self.at, self.id);
        self.net.with(|registry| {
            if registry.sockets.get(&at).is_some_and(|bound| bound.id == id) {
                registry.sockets.remove(&at);
            }
        });
    }
}

impl InBandSocket for SimSocket {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV6)> {
        let Some((bytes, from)) = self.inbox.recv().await else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        Ok((len, from))
    }

    fn send_to(&self, datagram: &[u8], to: SocketAddrV6) -> io::Result<()> {
        // A full queue loses the datagram, as the wire may.
        let _ = self.outbox.try_send((datagram.to_vec(), to, false));
        Ok(())
    }
}

/// A sync listener of the network.
#[derive(Debug)]
pub(crate) struct SimListener {
    at: SocketAddrV6,
    id: u64,
    inbox: mpsc::Receiver<(DuplexStream, SocketAddrV6)>,
    net: SimPeers,
}

impl Drop for SimListener {
    fn drop(&mut self) {
        let (at, id) = (self.at, self.id);
        self.net.with(|registry| {
            if registry
                .listeners
                .get(&at)
                .is_some_and(|listening| listening.id == id)
            {
                registry.listeners.remove(&at);
            }
        });
    }
}

impl SyncListener for SimListener {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddrV6)> {
        self.inbox
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl PeerNet for SimPeers {
    type InBand = SimSocket;
    type Stream = DuplexStream;
    type Listener = SimListener;

    fn bind_in_band(&self, at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<SimSocket> {
        let side = self.me().clone();
        let (inbox_sender, inbox) = mpsc::channel(DATAGRAM_QUEUE);
        let (outbox, relayed) = mpsc::channel(DATAGRAM_QUEUE);
        let id = self.with(|registry| {
            if registry.sockets.contains_key(&at) {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            registry.next_id += 1;
            let id = registry.next_id;
            registry.names.insert(*at.ip(), side.name);
            registry.sockets.insert(
                at,
                Bound {
                    side: side.clone(),
                    id,
                    inbox: inbox_sender,
                    outbox: outbox.clone(),
                },
            );
            Ok(id)
        })?;
        tokio::spawn(relay_datagrams(self.clone(), side, at, relayed));
        Ok(SimSocket {
            at,
            id,
            inbox,
            outbox,
            net: self.clone(),
        })
    }

    fn listen_sync(&self, at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<SimListener> {
        let side = self.me().clone();
        let (accept, inbox) = mpsc::channel(ACCEPT_QUEUE);
        let id = self.with(|registry| {
            if registry.listeners.contains_key(&at) {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            registry.next_id += 1;
            let id = registry.next_id;
            registry.names.insert(*at.ip(), side.name);
            registry.listeners.insert(at, Listening { side, id, accept });
            Ok(id)
        })?;
        Ok(SimListener {
            at,
            id,
            inbox,
            net: self.clone(),
        })
    }

    fn connect_sync(
        &self,
        target: &SyncTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        let (net, target, side) = (self.clone(), *target, self.me().clone());
        let number = side.streams.fetch_add(1, Ordering::Relaxed) + 1;
        let port = self.with(|registry| {
            registry.next_port = registry.next_port.wrapping_add(1).max(1);
            40_000_u16.saturating_add(registry.next_port % 20_000)
        });
        async move {
            let at_ms = net.inner.trace.now_ms();
            let from = SocketAddrV6::new(target.source(), port, 0, 0);
            let to = target.destination();
            let server = net.name_of(*to.ip());
            let label = format!("sync {} #{number}", side.name);
            let (index, listening) = net.with(|registry| {
                registry.opened.push(Opened {
                    at_ms,
                    client: side.name,
                    server: server.clone(),
                    served: false,
                });
                (registry.opened.len() - 1, registry.listeners.get(&to).cloned())
            });
            // Without a listener the receiver's kernel answers the SYN with a reset, if the SYN gets there.
            let receiver = listening.as_ref().map(|listening| listening.side.clone());
            let path = match &receiver {
                Some(receiver) => net.path((&side, *from.ip()), (receiver, *to.ip())).await,
                None => Ok(()),
            };
            if let Err(why) = path {
                net.inner
                    .trace
                    .record(format!("{label}: connects to {server}: no answer ({why})"));
                return std::future::pending().await;
            }
            let Some(listening) = listening else {
                net.inner
                    .trace
                    .record(format!("{label}: connects to {server}: refused, nothing listens"));
                return Err(io::ErrorKind::ConnectionRefused.into());
            };
            let (client, near) = tokio::io::duplex(STREAM_BUFFER);
            let (far, accepted) = tokio::io::duplex(STREAM_BUFFER);
            if listening.accept.try_send((accepted, from)).is_err() {
                net.inner.trace.record(format!(
                    "{label}: connects to {server}: refused, its queue is full"
                ));
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            net.with(|registry| registry.opened[index].served = true);
            net.inner
                .trace
                .record(format!("{label}: connects to {server}: accepted"));
            let receiver = listening.side;
            tokio::spawn(async move {
                let (from_client, to_client) = tokio::io::split(near);
                let (from_server, to_server) = tokio::io::split(far);
                let up = Relay {
                    net: net.clone(),
                    from: (side.clone(), *from.ip()),
                    to: (receiver.clone(), *to.ip()),
                    label: format!("{label} {} -> {}", side.name, receiver.name),
                };
                let down = Relay {
                    net,
                    from: (receiver.clone(), *to.ip()),
                    to: (side.clone(), *from.ip()),
                    label: format!("{label} {} -> {}", receiver.name, side.name),
                };
                // Both ends stay open until both ways are over.
                drop(tokio::join!(
                    up.run(from_client, to_server),
                    down.run(from_server, to_client)
                ));
            });
            Ok(client)
        }
    }
}

/// One way of a sync stream.
struct Relay {
    net: SimPeers,
    from: (Side, Ipv6Addr),
    to: (Side, Ipv6Addr),
    /// The trace's observer of this way.
    label: String,
}

impl Relay {
    /// Carries this way until its sender closes it: each chunk's whole frames cross if both `wgm0`s let
    /// them through now, and are lost otherwise. Gives back the receiving end, which stays open while the
    /// other way runs.
    async fn run(
        self,
        mut from: ReadHalf<DuplexStream>,
        mut to: WriteHalf<DuplexStream>,
    ) -> WriteHalf<DuplexStream> {
        let mut buffer = vec![0_u8; STREAM_BUFFER];
        let mut frames = FrameDecoder::new();
        loop {
            let read = from.read(&mut buffer).await.unwrap_or(0);
            let path = self
                .net
                .path((&self.from.0, self.from.1), (&self.to.0, self.to.1))
                .await;
            let lost = path
                .as_ref()
                .err()
                .map_or_else(String::new, |why| format!(" (lost: {why})"));
            if read == 0 {
                self.net
                    .inner
                    .trace
                    .record(format!("{}: end of stream{lost}", self.label));
                if path.is_ok() {
                    let _ = to.shutdown().await;
                }
                return to;
            }
            let mut input = &buffer[..read];
            while let Ok(Some(body)) = frames.next_frame(&mut input) {
                let what = self.describe(&body, path.is_ok());
                self.net
                    .inner
                    .trace
                    .record(format!("{}: {what}{lost}", self.label));
                if path.is_ok() {
                    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
                    if to.write_all(&len).await.is_err() || to.write_all(&body).await.is_err() {
                        return to;
                    }
                }
            }
        }
    }

    /// The frame's name, with the serials of the rosters and the number of records an `Update` carries;
    /// a roster that crosses is noted ([`SimPeers::carried`]).
    fn describe(&self, body: &[u8], crosses: bool) -> String {
        let Ok(msg) = decode_envelope(body) else {
            return "an undecodable frame".to_owned();
        };
        let Msg::Update(update) = &msg else {
            return name(&msg).to_owned();
        };
        let serials: Vec<u64> = update.roster_path.iter().map(roster_serial).collect();
        if crosses {
            let (from, to) = (self.from.0.name, self.to.0.name.to_owned());
            self.net.with(|registry| {
                registry
                    .carried
                    .extend(serials.iter().map(|serial| (from, to.clone(), *serial)));
            });
        }
        format!("Update (rosters {serials:?}, {} record(s))", update.records.len())
    }
}
