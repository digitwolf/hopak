//! The model WireGuard device (DESIGN.md sections 5.2, 5.7 and 14): what the path manager relies on, and no
//! more.
//!
//! It holds peers with their endpoints, allowed addresses, keepalives, sessions and counters, and it moves
//! messages, not bytes: a message names its sender's and receiver's keys, which stands for WireGuard's
//! authentication. The list it follows is section 14's, which `tests/model.rs` asserts:
//!
//! - every authenticated message moves the endpoint to its source, in arrival order (C1);
//! - `SetEndpoint` keeps the session (C2), and a snapshot shows the current endpoint (C3);
//! - a data message for a peer without a session waits in the staged queue and starts a handshake to the
//!   current endpoint (C4), at most one initiation per 5 s, retried every 5 s plus up to 333 ms of jitter
//!   for 90 s;
//! - `rx` rises for data (C5); `tx` counts handshakes, keepalives and data; `rx` counts keepalives in the
//!   kernel flavour and not in the engine flavour;
//! - an endpoint inside a prefix another peer owns nests the message inside that peer's session (C6); a
//!   relay forwards a nested message between the transport addresses of two of its peers;
//! - a pinned peer's nested messages are dropped before the socket, so they move nothing (C7); a pin
//!   lapses after 2 s, the dead-man limit of the Linux pin elements;
//! - any authenticated message either way re-arms the persistent keepalive; the 10 s reply keepalive
//!   follows data only; a change of the keepalive from 0 sends one at once.
//!
//! A session is usable for 180 s; a sender whose session is 120 s old starts a new handshake, and so does
//! one whose data went unanswered for 15 s.

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, ready};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hopak_core::{BackendCaps, DeviceSpec, IpNet, Mono, PeerOp, PeerStats, WgBackend, WgError};
use hopak_proto::{AddressPlan, NodeId, WgPublicKey};

use crate::rand::Rng;

/// A session is rejected this long after its handshake.
pub const REJECT_AFTER: Duration = Duration::from_secs(180);
/// A sender starts a new handshake once its session is this old.
pub const REKEY_AFTER: Duration = Duration::from_secs(120);
/// At most one initiation per this time, and the base of the retry interval.
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// The most jitter added to a retry, in milliseconds.
pub const REKEY_JITTER_MS: u64 = 333;
/// Initiations are retried this long, then the staged messages are dropped.
pub const REKEY_ATTEMPT: Duration = Duration::from_secs(90);
/// A keepalive answers received data after this long without a message sent.
pub const REPLY_KEEPALIVE: Duration = Duration::from_secs(10);
/// Data that went unanswered this long starts a new handshake.
pub const NEW_HANDSHAKE: Duration = Duration::from_secs(15);
/// A pin lapses this long after it was put in force.
pub const PIN_DEAD_MAN: Duration = Duration::from_secs(2);
/// The staged queue holds at most this many messages per peer.
const STAGED: usize = 128;
/// The size of a handshake initiation.
const INIT_LEN: u64 = 148;
/// The size of a handshake response.
const RESP_LEN: u64 = 92;
/// The size of a keepalive.
const KEEPALIVE_LEN: u64 = 32;
/// The IPv6 and UDP headers of a nested message or an in-band datagram.
const UDP6_LEN: u64 = 48;

/// Which backend the model counts like (DESIGN.md section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    /// Kernel WireGuard: `rx` counts keepalives.
    Kernel,
    /// The GotaTun engine: `rx` does not count keepalives.
    Engine,
}

/// A UDP datagram that carries one WireGuard message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wire {
    /// The source address as the receiver sees it; the network fills it in for an outer datagram.
    pub src: SocketAddr,
    /// The destination.
    pub dst: SocketAddr,
    /// The message.
    pub msg: Msg,
}

/// A WireGuard message: who sent it to whom, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    /// The sender's key.
    pub from: WgPublicKey,
    /// The receiver's key.
    pub to: WgPublicKey,
    /// What it is.
    pub kind: MsgKind,
}

/// The kinds of WireGuard message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgKind {
    /// A handshake initiation.
    Init,
    /// A handshake response.
    Resp,
    /// A keepalive: a data message without a packet.
    Keepalive,
    /// A data message with the packet it carries.
    Data(Payload),
}

/// The packet inside a data message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// An in-band datagram to port 8766, encoded.
    InBand(Vec<u8>),
    /// A datagram of the simulated traffic.
    App {
        /// The flow.
        flow: u32,
        /// Its number in the flow.
        seq: u64,
        /// The packet's length in bytes.
        len: u16,
    },
    /// A nested datagram between two transport addresses, through a relay.
    Nested(Box<Wire>),
}

impl Payload {
    /// The length of the IP packet.
    fn len(&self) -> u64 {
        match self {
            Self::InBand(bytes) => u64::try_from(bytes.len())
                .unwrap_or(u64::MAX)
                .saturating_add(UDP6_LEN),
            Self::App { len, .. } => u64::from(*len),
            Self::Nested(wire) => wire.msg.size().saturating_add(UDP6_LEN),
        }
    }
}

impl Msg {
    /// The size of the message on the wire.
    pub fn size(&self) -> u64 {
        match &self.kind {
            MsgKind::Init => INIT_LEN,
            MsgKind::Resp => RESP_LEN,
            MsgKind::Keepalive => KEEPALIVE_LEN,
            MsgKind::Data(payload) => {
                KEEPALIVE_LEN.saturating_add(payload.len().div_ceil(16).saturating_mul(16))
            }
        }
    }
}

/// What the device hands the host: a packet that arrived for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// An in-band datagram from a peer.
    InBand {
        /// The peer.
        from: NodeId,
        /// The datagram.
        bytes: Vec<u8>,
    },
    /// A datagram of the simulated traffic.
    App {
        /// The flow.
        flow: u32,
        /// Its number.
        seq: u64,
    },
}

/// A datagram the device sends on its socket; the network gives it a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// Where it goes.
    pub dst: SocketAddr,
    /// The message.
    pub msg: Msg,
}

/// One peer of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Peer {
    node: NodeId,
    allowed: Vec<IpNet>,
    endpoint: Option<SocketAddr>,
    keepalive_s: u16,
    session: Option<Mono>,
    init_sent: Option<Mono>,
    retry_at: Option<Mono>,
    attempt_since: Option<Mono>,
    staged: VecDeque<Payload>,
    rx: u64,
    tx: u64,
    last_sent: Mono,
    last_recv: Mono,
    reply_due: Option<Mono>,
    unanswered_since: Option<Mono>,
}

/// The model device of one node.
#[derive(Debug)]
pub struct ModelDevice {
    node: NodeId,
    key: WgPublicKey,
    port: u16,
    flavour: Flavour,
    plan: AddressPlan,
    relays: Vec<NodeId>,
    peers: BTreeMap<WgPublicKey, Peer>,
    keys: BTreeMap<NodeId, WgPublicKey>,
    pins: BTreeMap<Ipv6Addr, Mono>,
    now: Mono,
    jitter: Rng,
    out: Vec<Outgoing>,
    delivered: Vec<Delivery>,
}

impl ModelDevice {
    /// A device without peers. `relays` are the relays of the mesh, whose prefixes a pin covers.
    pub fn new(
        node: NodeId,
        key: WgPublicKey,
        port: u16,
        flavour: Flavour,
        plan: AddressPlan,
        relays: Vec<NodeId>,
        jitter: Rng,
    ) -> Self {
        Self {
            node,
            key,
            port,
            flavour,
            plan,
            relays,
            peers: BTreeMap::new(),
            keys: BTreeMap::new(),
            pins: BTreeMap::new(),
            now: Mono::ZERO,
            jitter,
            out: Vec::new(),
            delivered: Vec::new(),
        }
    }

    /// The device's key.
    pub fn key(&self) -> WgPublicKey {
        self.key
    }

    /// Sets the time of what follows.
    pub fn set_now(&mut self, now: Mono) {
        self.now = self.now.max(now);
    }

    /// Takes the datagrams the device sent since the last call.
    pub fn take_out(&mut self) -> Vec<Outgoing> {
        std::mem::take(&mut self.out)
    }

    /// Takes the packets delivered to the host since the last call.
    pub fn take_delivered(&mut self) -> Vec<Delivery> {
        std::mem::take(&mut self.delivered)
    }

    /// The endpoint of a peer.
    pub fn endpoint(&self, peer: NodeId) -> Option<SocketAddr> {
        self.keys
            .get(&peer)
            .and_then(|key| self.peers.get(key))
            .and_then(|p| p.endpoint)
    }

    /// The persistent keepalive of a peer.
    pub fn keepalive(&self, peer: NodeId) -> Option<u16> {
        self.keys
            .get(&peer)
            .and_then(|key| self.peers.get(key))
            .map(|p| p.keepalive_s)
    }

    /// Whether the peer has a session that is not rejected yet.
    pub fn has_session(&self, peer: NodeId) -> bool {
        let now = self.now;
        self.keys
            .get(&peer)
            .and_then(|key| self.peers.get(key))
            .is_some_and(|p| p.session.is_some_and(|at| now.since(at) < REJECT_AFTER))
    }

    /// The transport addresses of `peer` in every relay prefix: what a pin of it covers.
    fn transport_addrs(&self, peer: NodeId) -> Vec<Ipv6Addr> {
        self.relays
            .iter()
            .filter_map(|relay| self.plan.ula().transport(*relay, peer).ok())
            .collect()
    }

    /// Pins a peer: its nested messages are dropped before the socket for [`PIN_DEAD_MAN`] at most.
    pub fn pin(&mut self, peer: NodeId) {
        let until = self.now.saturating_add(PIN_DEAD_MAN);
        for addr in self.transport_addrs(peer) {
            self.pins.insert(addr, until);
        }
    }

    /// Lifts the pin of a peer.
    pub fn unpin(&mut self, peer: NodeId) {
        for addr in self.transport_addrs(peer) {
            self.pins.remove(&addr);
        }
    }

    /// Whether a peer is pinned now.
    pub fn pinned(&self, peer: NodeId) -> bool {
        self.transport_addrs(peer)
            .iter()
            .any(|addr| self.pins.get(addr).is_some_and(|until| *until > self.now))
    }

    /// Whether an endpoint is a relay handle or another mesh address, not a real one.
    pub fn is_handle(&self, endpoint: SocketAddr) -> bool {
        self.plan.contains(endpoint.ip().to_canonical())
    }

    /// Sends a packet from the host to a peer.
    pub fn send(&mut self, peer: NodeId, payload: Payload) {
        if let Some(key) = self.keys.get(&peer).copied() {
            self.send_data(key, payload, 0);
        }
    }

    /// Sends a data message through the session with `key`, or stages it and starts a handshake.
    fn send_data(&mut self, key: WgPublicKey, payload: Payload, depth: u8) {
        let now = self.now;
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let live = peer.session.is_some_and(|at| now.since(at) < REJECT_AFTER);
        if !live {
            if peer.staged.len() >= STAGED {
                peer.staged.pop_front();
            }
            peer.staged.push_back(payload);
            self.initiate(key, depth);
            return;
        }
        let rekey = peer.session.is_some_and(|at| now.since(at) >= REKEY_AFTER);
        if peer.unanswered_since.is_none() {
            peer.unanswered_since = Some(now);
        }
        self.transmit(key, MsgKind::Data(payload), depth);
        if rekey {
            self.initiate(key, depth);
        }
    }

    /// Sends a handshake initiation, at most one per [`REKEY_TIMEOUT`].
    fn initiate(&mut self, key: WgPublicKey, depth: u8) {
        let now = self.now;
        let jitter = Duration::from_millis(self.jitter.below(REKEY_JITTER_MS + 1));
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        if peer.endpoint.is_none() || peer.init_sent.is_some_and(|at| now.since(at) < REKEY_TIMEOUT) {
            return;
        }
        peer.init_sent = Some(now);
        peer.retry_at = Some(now.saturating_add(REKEY_TIMEOUT).saturating_add(jitter));
        if peer.attempt_since.is_none() {
            peer.attempt_since = Some(now);
        }
        self.transmit(key, MsgKind::Init, depth);
    }

    /// Puts a message on the way to the peer's endpoint: on the socket, or nested inside the session of
    /// the peer that owns the endpoint's prefix (C6).
    fn transmit(&mut self, key: WgPublicKey, kind: MsgKind, depth: u8) {
        let now = self.now;
        let me = self.key;
        let node = self.node;
        let port = self.port;
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let Some(endpoint) = peer.endpoint else {
            return;
        };
        let msg = Msg {
            from: me,
            to: key,
            kind,
        };
        peer.tx = peer.tx.saturating_add(msg.size());
        peer.last_sent = now;
        peer.reply_due = None;
        let owner = self
            .peers
            .iter()
            .find(|(other, p)| **other != key && p.allowed.iter().any(|net| net.contains(endpoint.ip())))
            .map(|(other, p)| (*other, p.node));
        match owner {
            Some((relay, relay_node)) => {
                if depth > 0 {
                    return;
                }
                let Ok(src) = self.plan.ula().transport(relay_node, node) else {
                    return;
                };
                let inner = Wire {
                    src: SocketAddr::new(IpAddr::V6(src), port),
                    dst: endpoint,
                    msg,
                };
                self.send_data(relay, Payload::Nested(Box::new(inner)), depth + 1);
            }
            None => self.out.push(Outgoing { dst: endpoint, msg }),
        }
    }

    /// Takes a datagram that arrived on the socket.
    pub fn receive(&mut self, wire: Wire) {
        self.receive_at(wire, 0);
    }

    fn receive_at(&mut self, wire: Wire, depth: u8) {
        let now = self.now;
        let flavour = self.flavour;
        let Wire { src, dst: _, msg } = wire;
        if msg.to != self.key {
            return;
        }
        let key = msg.from;
        let size = msg.size();
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let live = peer.session.is_some_and(|at| now.since(at) < REJECT_AFTER);
        match &msg.kind {
            MsgKind::Init => {
                peer.session = Some(now);
                peer.init_sent = None;
                peer.retry_at = None;
                peer.attempt_since = None;
            }
            MsgKind::Resp => {
                if peer.init_sent.is_none() {
                    return;
                }
                peer.session = Some(now);
                peer.retry_at = None;
                peer.attempt_since = None;
            }
            MsgKind::Keepalive | MsgKind::Data(_) => {
                if !live {
                    return;
                }
            }
        }
        // Authenticated: the endpoint follows (C1), and both timers re-arm.
        peer.endpoint = Some(src);
        peer.last_recv = now;
        peer.unanswered_since = None;
        let counted = !matches!((flavour, &msg.kind), (Flavour::Engine, MsgKind::Keepalive));
        if counted {
            peer.rx = peer.rx.saturating_add(size);
        }
        let node = peer.node;
        // What answers a message starts afresh: `depth` counts nesting on the way in, not on the way out.
        match msg.kind {
            MsgKind::Init => self.transmit(key, MsgKind::Resp, 0),
            MsgKind::Resp => self.flush(key),
            MsgKind::Keepalive => {}
            MsgKind::Data(payload) => {
                if let Some(peer) = self.peers.get_mut(&key) {
                    peer.reply_due = Some(now.saturating_add(REPLY_KEEPALIVE));
                }
                self.payload(key, node, payload, depth);
            }
        }
    }

    /// Sends what waited for a session.
    fn flush(&mut self, key: WgPublicKey) {
        let staged = self
            .peers
            .get_mut(&key)
            .map(|p| std::mem::take(&mut p.staged))
            .unwrap_or_default();
        for payload in staged {
            self.send_data(key, payload, 0);
        }
    }

    /// Takes the packet of a data message from the peer `from`.
    fn payload(&mut self, from: WgPublicKey, node: NodeId, payload: Payload, depth: u8) {
        match payload {
            Payload::InBand(bytes) => self.delivered.push(Delivery::InBand { from: node, bytes }),
            Payload::App { flow, seq, .. } => self.delivered.push(Delivery::App { flow, seq }),
            Payload::Nested(inner) => self.nested(from, node, *inner, depth),
        }
    }

    /// A nested datagram from the peer `relay_node`: delivered to the socket when it is for this node's
    /// transport address in that relay's prefix, forwarded when this node is the relay.
    fn nested(&mut self, from: WgPublicKey, relay_node: NodeId, inner: Wire, depth: u8) {
        if depth > 1 {
            return;
        }
        let IpAddr::V6(dst) = inner.dst.ip() else {
            return;
        };
        let IpAddr::V6(src) = inner.src.ip() else {
            return;
        };
        let mine = self.plan.ula().transport(relay_node, self.node).ok();
        if mine == Some(dst) && inner.dst.port() == self.port {
            // The pin drops it before the socket: it moves nothing (C7).
            if self.pins.get(&src).is_some_and(|until| *until > self.now) {
                return;
            }
            self.receive_at(inner, depth + 1);
            return;
        }
        let own_prefix = self.plan.ula().transport_prefix(self.node).ok();
        if !own_prefix.is_some_and(|prefix| prefix.contains(dst)) {
            return;
        }
        // The relay forwards only what the sending peer owns, to the peer that owns the destination.
        let owns = |p: &Peer, ip: Ipv6Addr| p.allowed.iter().any(|net| net.contains(IpAddr::V6(ip)));
        if !self.peers.get(&from).is_some_and(|p| owns(p, src)) {
            return;
        }
        let Some(to) = self.peers.iter().find(|(_, p)| owns(p, dst)).map(|(key, _)| *key) else {
            return;
        };
        self.send_data(to, Payload::Nested(Box::new(inner)), 0);
    }

    /// Runs the timers that are due.
    pub fn timers(&mut self) {
        let now = self.now;
        self.pins.retain(|_, until| *until > now);
        let keys: Vec<WgPublicKey> = self.peers.keys().copied().collect();
        for key in keys {
            let Some(peer) = self.peers.get_mut(&key) else {
                continue;
            };
            if peer
                .attempt_since
                .is_some_and(|since| now.since(since) >= REKEY_ATTEMPT)
            {
                peer.staged.clear();
                peer.attempt_since = None;
                peer.retry_at = None;
            }
            let retry = peer.retry_at.is_some_and(|at| at <= now);
            let unanswered = peer
                .unanswered_since
                .is_some_and(|since| now.since(since) >= NEW_HANDSHAKE);
            let keepalive = peer.keepalive_s > 0
                && now.since(peer.last_sent.max(peer.last_recv))
                    >= Duration::from_secs(u64::from(peer.keepalive_s));
            let reply = peer.reply_due.is_some_and(|at| at <= now);
            if retry {
                peer.retry_at = None;
            }
            if unanswered {
                peer.unanswered_since = None;
            }
            if reply {
                peer.reply_due = None;
            }
            if retry || unanswered {
                peer.init_sent = None;
                self.initiate(key, 0);
            }
            if keepalive || reply {
                self.send_keepalive(key);
            }
        }
    }

    /// Sends a keepalive, or starts a handshake without a session.
    fn send_keepalive(&mut self, key: WgPublicKey) {
        let now = self.now;
        let Some(peer) = self.peers.get(&key) else {
            return;
        };
        if peer.session.is_some_and(|at| now.since(at) < REJECT_AFTER) {
            self.transmit(key, MsgKind::Keepalive, 0);
        } else {
            self.initiate(key, 0);
            if let Some(peer) = self.peers.get_mut(&key) {
                peer.last_sent = now;
            }
        }
    }

    /// The earliest time a timer is due.
    pub fn next_timer(&self) -> Option<Mono> {
        let pins = self.pins.values().copied();
        let peers = self.peers.values().flat_map(|p| {
            let keepalive = (p.keepalive_s > 0).then(|| {
                p.last_sent
                    .max(p.last_recv)
                    .saturating_add(Duration::from_secs(u64::from(p.keepalive_s)))
            });
            let giveup = p.attempt_since.map(|since| since.saturating_add(REKEY_ATTEMPT));
            let unanswered = p
                .unanswered_since
                .map(|since| since.saturating_add(NEW_HANDSHAKE));
            [p.retry_at, keepalive, p.reply_due, giveup, unanswered]
        });
        pins.chain(peers.flatten()).min()
    }

    fn apply_op(&mut self, op: &PeerOp) {
        let now = self.now;
        match op {
            PeerOp::Upsert {
                key,
                allowed_ips,
                keepalive_s,
                initial_endpoint,
                ..
            } => {
                let node = self.keys.iter().find(|(_, k)| *k == key).map(|(n, _)| *n);
                if let Some(peer) = self.peers.get_mut(key) {
                    peer.allowed.clone_from(allowed_ips);
                    let from_zero = peer.keepalive_s == 0 && *keepalive_s > 0;
                    peer.keepalive_s = *keepalive_s;
                    if from_zero {
                        self.send_keepalive(*key);
                    }
                    return;
                }
                let Some(node) = node else {
                    return;
                };
                self.peers.insert(
                    *key,
                    Peer {
                        node,
                        allowed: allowed_ips.clone(),
                        endpoint: *initial_endpoint,
                        keepalive_s: *keepalive_s,
                        session: None,
                        init_sent: None,
                        retry_at: None,
                        attempt_since: None,
                        staged: VecDeque::new(),
                        rx: 0,
                        tx: 0,
                        last_sent: now,
                        last_recv: now,
                        reply_due: None,
                        unanswered_since: None,
                    },
                );
                if *keepalive_s > 0 {
                    self.send_keepalive(*key);
                }
            }
            PeerOp::SetKeepalive { key, keepalive_s } => {
                let Some(peer) = self.peers.get_mut(key) else {
                    return;
                };
                let from_zero = peer.keepalive_s == 0 && *keepalive_s > 0;
                peer.keepalive_s = *keepalive_s;
                if from_zero {
                    self.send_keepalive(*key);
                }
            }
            PeerOp::SetEndpoint { key, endpoint } => {
                if let Some(peer) = self.peers.get_mut(key) {
                    peer.endpoint = Some(*endpoint);
                }
            }
            PeerOp::SetEndpointIf {
                key,
                expect,
                endpoint,
            } => {
                if let Some(peer) = self.peers.get_mut(key)
                    && peer.endpoint == Some(*expect)
                {
                    peer.endpoint = Some(*endpoint);
                }
            }
            PeerOp::Remove { key } => {
                self.peers.remove(key);
            }
        }
    }

    /// Names the node a key belongs to, before the peer is created.
    pub fn know(&mut self, node: NodeId, key: WgPublicKey) {
        self.keys.insert(node, key);
    }

    fn stats(&self) -> Vec<PeerStats> {
        let now = self.now;
        self.peers
            .iter()
            .map(|(key, p)| PeerStats {
                key: *key,
                endpoint: p.endpoint,
                handshake_age: p.session.map(|at| now.since(at)),
                rx_bytes: p.rx,
                tx_bytes: p.tx,
            })
            .collect()
    }
}

impl WgBackend for ModelDevice {
    fn caps(&self) -> BackendCaps {
        BackendCaps {
            survives_agent_restart: self.flavour == Flavour::Kernel,
            poll_only: true,
        }
    }

    fn configure(&mut self, _dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> + Send {
        ready(Ok(()))
    }

    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> + Send {
        for op in ops {
            self.apply_op(op);
        }
        ready(Ok(()))
    }

    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send {
        ready(Ok(self.stats()))
    }
}

/// The value of a future that is ready at once, as every future of the model is.
pub fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(value) => Some(value),
        std::task::Poll::Pending => None,
    }
}
