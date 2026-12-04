//! The world of one run: the nodes, each a [`PathManager`] driving a model device as the agent drives the
//! kernel, the underlay between them, the traffic, and one virtual clock (DESIGN.md sections 12.2 and 14).
//!
//! Events are kept in one ordered map by time and arrival, so a run is a function of its seed. The driver
//! of each node follows section 12.2: the actions of one step are executed in order before the next event
//! is fed in, and at every deadline of the path manager it is given a fresh snapshot.
//!
//! The driver also checks, as each action is executed, the rules section 6.4 builds the upgrade on: a
//! `Probe` with a step, a `Commit` and a `CommitAck` leave only while the receiver is pinned and its
//! endpoint is a real address; a relay handle is never written while a pin is in force; and a node that
//! received its peer's fallback `Probe` for one of its probes sends no further `Probe` of that step (row
//! 101). A breach is a violation of the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use hopak_core::path::{Action, Event, LocalAddr, LocalNet, PathConfig, PathManager, PathState, SiteKey};
use hopak_core::{IpNet, Mono, PeerOp, Seed};
use hopak_proto::{AddressPlan, InBand, NodeId, inband};

use crate::net::{Attach, Net};
use crate::wg::{Delivery, ModelDevice, Payload, now_or_never};

/// How many events at one instant a node may take before the run counts as stuck.
const SPIN_LIMIT: u32 = 20_000;

/// One node of the world.
#[derive(Debug)]
pub struct Node {
    /// Its path manager.
    pub pm: PathManager,
    /// Its WireGuard device.
    pub dev: ModelDevice,
    /// Its network as the host sees it.
    pub local: LocalNet,
    tick: Option<(Mono, u64)>,
    timer: Option<(Mono, u64)>,
    generation: u64,
    states: BTreeMap<NodeId, PathState>,
    spin: (Mono, u32),
}

/// A datagram of the simulated traffic, as sent.
#[derive(Debug, Clone)]
pub struct Flow {
    /// The sender.
    pub from: NodeId,
    /// The receiver.
    pub to: NodeId,
    /// The time between two datagrams.
    pub interval: Duration,
    /// Their length.
    pub len: u16,
    /// When the flow starts and stops.
    pub start: Mono,
    /// When the flow stops.
    pub stop: Mono,
    /// When each datagram was sent, by number.
    pub sent: Vec<Mono>,
    /// When each datagram arrived, by number.
    pub received: BTreeMap<u64, Mono>,
}

impl Flow {
    /// The share of the datagrams sent in `from..to` that arrived, or `None` if none was sent.
    pub fn delivered(&self, from: Mono, to: Mono) -> Option<f64> {
        let sent: Vec<u64> = (0_u64..)
            .zip(&self.sent)
            .filter(|(_, at)| **at >= from && **at < to)
            .map(|(seq, _)| seq)
            .collect();
        let arrived = sent.iter().filter(|seq| self.received.contains_key(seq)).count();
        #[expect(clippy::cast_precision_loss, reason = "counts of a run are far below 2^52")]
        let share = (!sent.is_empty()).then(|| arrived as f64 / sent.len() as f64);
        share
    }

    /// The longest stretch of datagrams sent in `from..to` that all got lost, from the first one's send
    /// time to the send time of the next one that arrived, with when it started. The stretch before the
    /// first datagram that arrived does not count: it is the first handshake's.
    pub fn longest_loss(&self, from: Mono, to: Mono) -> (Duration, Mono) {
        let mut longest = (Duration::ZERO, from);
        let mut since: Option<Mono> = None;
        let mut arrived = false;
        for (seq, at) in (0_u64..).zip(&self.sent) {
            if *at < from || *at >= to {
                continue;
            }
            if self.received.contains_key(&seq) {
                if let Some(start) = since.take()
                    && arrived
                    && at.since(start) > longest.0
                {
                    longest = (at.since(start), start);
                }
                arrived = true;
            } else if since.is_none() {
                since = Some(*at);
            }
        }
        longest
    }

    /// The datagrams sent in `from..to` that never arrived.
    pub fn lost(&self, from: Mono, to: Mono) -> usize {
        (0_u64..)
            .zip(&self.sent)
            .filter(|(seq, at)| **at >= from && **at < to && !self.received.contains_key(seq))
            .count()
    }
}

/// What a script does at its time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Script {
    /// Drops the direct datagrams from the first node to the second.
    Cut(NodeId, NodeId),
    /// Ends a cut.
    Heal(NodeId, NodeId),
    /// Moves a node to another attachment, as a change of network.
    Move(NodeId, Attach, LocalNet),
    /// Records the endpoints of every pair under a label, for the checks.
    Sample(&'static str),
}

/// An event of the world.
#[derive(Debug, Clone)]
enum Ev {
    Arrive { to: NodeId, wire: crate::wg::Wire },
    Tick { node: NodeId, generation: u64 },
    Timer { node: NodeId, generation: u64 },
    App { flow: usize },
    Script(Script),
}

/// The endpoints of the pair under watch at one time: the first node's for the second, the second's for
/// the first.
pub type Endpoints = (Option<SocketAddr>, Option<SocketAddr>);

/// The world of one run.
#[derive(Debug)]
pub struct World {
    /// The time.
    pub now: Mono,
    queue: BTreeMap<(Mono, u64), Ev>,
    sequence: u64,
    /// The underlay.
    pub net: Net,
    /// The nodes.
    pub nodes: BTreeMap<NodeId, Node>,
    /// The traffic.
    pub flows: Vec<Flow>,
    /// What happened, line by line: two runs of one seed write the same.
    pub trace: String,
    /// Breaches of the rules of section 6.4, and a run that got stuck.
    pub violations: Vec<String>,
    /// The pair under watch.
    pub pair: (NodeId, NodeId),
    /// The endpoints of the pair at each sample, by label.
    pub samples: BTreeMap<&'static str, Endpoints>,
    /// When the pair's endpoints turned direct on both ends, and when they stopped being.
    pub direct_spans: Vec<(Mono, Option<Mono>)>,
    plan: AddressPlan,
    stuck: bool,
    /// Each stepped `Probe` sent, by sender and txid, with its round and step.
    stepped: BTreeMap<(NodeId, u64), (u64, u32)>,
    /// The steps a node's peer gave up with a fallback `Probe`, by node, round and step.
    given_up: BTreeSet<(NodeId, u64, u32)>,
}

impl World {
    /// A world without nodes.
    pub fn new(net: Net, plan: AddressPlan, pair: (NodeId, NodeId)) -> Self {
        Self {
            now: Mono::ZERO,
            queue: BTreeMap::new(),
            sequence: 0,
            net,
            nodes: BTreeMap::new(),
            flows: Vec::new(),
            trace: String::new(),
            violations: Vec::new(),
            pair,
            samples: BTreeMap::new(),
            direct_spans: Vec::new(),
            plan,
            stuck: false,
            stepped: BTreeMap::new(),
            given_up: BTreeSet::new(),
        }
    }

    /// Adds a node with its device, at time zero.
    pub fn add_node(&mut self, id: NodeId, seed: &Seed, epoch: u64, dev: ModelDevice, local: LocalNet) {
        let pm = PathManager::new(seed, self.now, epoch);
        self.nodes.insert(
            id,
            Node {
                pm,
                dev,
                local,
                tick: None,
                timer: None,
                generation: 0,
                states: BTreeMap::new(),
                spin: (Mono::ZERO, 0),
            },
        );
    }

    /// Gives a node its configuration and network, and creates its peers on its device with the endpoint
    /// the path manager gives (section 6.1, case a) and the keepalive the netmap fixes (section 5.7).
    pub fn configure(&mut self, id: NodeId, config: &PathConfig, relay: bool) {
        let local = match self.nodes.get(&id) {
            Some(node) => node.local.clone(),
            None => return,
        };
        let me_static = !config.own.statics.is_empty();
        self.feed(id, Event::NetChanged(local));
        self.feed(id, Event::Peers(config.clone()));
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        node.dev.set_now(self.now);
        let mut ops = Vec::new();
        for peer in &config.peers {
            node.dev.know(peer.node, peer.key);
            let keepalive_s = if peer.is_static() && !me_static {
                hopak_core::KEEPALIVE_S
            } else {
                0
            };
            ops.push(PeerOp::Upsert {
                key: peer.key,
                psk: None,
                allowed_ips: allowed(self.plan, config.me, relay, peer.node, config),
                keepalive_s,
                initial_endpoint: node.pm.initial_endpoint(self.now, peer.node),
            });
        }
        let _ = now_or_never(hopak_core::WgBackend::apply(&mut node.dev, &ops));
        self.settle(id);
    }

    /// Adds a flow of datagrams.
    pub fn add_flow(&mut self, flow: Flow) {
        let start = flow.start;
        self.flows.push(flow);
        let index = self.flows.len() - 1;
        self.push(start, Ev::App { flow: index });
    }

    /// Schedules a script.
    pub fn at(&mut self, time: Mono, script: Script) {
        self.push(time, Ev::Script(script));
    }

    fn push(&mut self, time: Mono, event: Ev) {
        self.sequence += 1;
        self.queue.insert((time.max(self.now), self.sequence), event);
    }

    /// Runs until `end`, or until the run got stuck.
    pub fn run(&mut self, end: Mono) {
        while let Some(entry) = self.queue.first_entry() {
            if entry.key().0 > end || self.stuck {
                break;
            }
            let ((time, _), event) = entry.remove_entry();
            self.now = time;
            self.handle(event);
            self.watch_pair();
        }
        self.now = self.now.max(end);
    }

    fn handle(&mut self, event: Ev) {
        let now = self.now;
        match event {
            Ev::Arrive { to, wire } => {
                if let Some(node) = self.nodes.get_mut(&to) {
                    node.dev.set_now(now);
                    node.dev.receive(wire);
                }
                self.settle(to);
            }
            Ev::Tick { node, generation } => {
                let Some(n) = self.nodes.get_mut(&node) else {
                    return;
                };
                if n.tick.map(|(_, g)| g) != Some(generation) {
                    return;
                }
                n.tick = None;
                n.dev.set_now(now);
                let stats = now_or_never(hopak_core::WgBackend::snapshot(&mut n.dev))
                    .and_then(Result::ok)
                    .unwrap_or_default();
                self.feed(node, Event::Tick(stats));
            }
            Ev::Timer { node, generation } => {
                let Some(n) = self.nodes.get_mut(&node) else {
                    return;
                };
                if n.timer.map(|(_, g)| g) != Some(generation) {
                    return;
                }
                n.timer = None;
                n.dev.set_now(now);
                n.dev.timers();
                self.settle(node);
            }
            Ev::App { flow } => self.app(flow),
            Ev::Script(script) => self.script(script),
        }
    }

    fn app(&mut self, index: usize) {
        let now = self.now;
        let Some(flow) = self.flows.get_mut(index) else {
            return;
        };
        if now >= flow.stop {
            return;
        }
        let seq = u64::try_from(flow.sent.len()).unwrap_or(u64::MAX);
        flow.sent.push(now);
        let (from, to, len, next) = (flow.from, flow.to, flow.len, now.saturating_add(flow.interval));
        let flow_id = u32::try_from(index).unwrap_or(u32::MAX);
        if let Some(node) = self.nodes.get_mut(&from) {
            node.dev.set_now(now);
            node.dev.send(
                to,
                Payload::App {
                    flow: flow_id,
                    seq,
                    len,
                },
            );
        }
        self.settle(from);
        self.push(next, Ev::App { flow: index });
    }

    fn script(&mut self, script: Script) {
        let now = self.now;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write on String is infallible"
        )]
        let _ = writeln!(self.trace, "{now} script {script:?}");
        match script {
            Script::Cut(a, b) => {
                self.net.cuts.insert((a, b));
            }
            Script::Heal(a, b) => {
                self.net.cuts.remove(&(a, b));
            }
            Script::Move(node, attach, local) => {
                self.net.attach.insert(node, attach);
                if let Some(n) = self.nodes.get_mut(&node) {
                    n.local = local.clone();
                }
                self.feed(node, Event::NetChanged(local));
            }
            Script::Sample(label) => {
                let endpoints = self.endpoints();
                self.samples.insert(label, endpoints);
            }
        }
    }

    /// The endpoints of the pair under watch.
    pub fn endpoints(&self) -> Endpoints {
        let (a, b) = self.pair;
        let of = |x: NodeId, y: NodeId| self.nodes.get(&x).and_then(|n| n.dev.endpoint(y));
        (of(a, b), of(b, a))
    }

    /// Whether an endpoint is a real address.
    pub fn is_real(&self, endpoint: Option<SocketAddr>) -> bool {
        endpoint.is_some_and(|addr| !self.plan.contains(addr.ip().to_canonical()))
    }

    fn watch_pair(&mut self) {
        let (a, b) = self.endpoints();
        let direct = self.is_real(a) && self.is_real(b);
        let open = self.direct_spans.last().is_some_and(|(_, end)| end.is_none());
        if direct && !open {
            self.direct_spans.push((self.now, None));
        } else if !direct
            && open
            && let Some(span) = self.direct_spans.last_mut()
        {
            span.1 = Some(self.now);
        }
    }

    /// Feeds an event to a node's path manager and executes what it gives, in order.
    fn feed(&mut self, id: NodeId, event: Event) {
        let now = self.now;
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let actions = node.pm.step(now, event);
        for action in actions {
            self.execute(id, &action);
        }
        self.settle(id);
    }

    fn execute(&mut self, id: NodeId, action: &Action) {
        let now = self.now;
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        node.dev.set_now(now);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write on String is infallible"
        )]
        let _ = writeln!(self.trace, "{now} n{id} {}", describe(action));
        match action {
            Action::SetEndpoint { peer, endpoint, .. } | Action::SetEndpointIf { peer, endpoint, .. } => {
                if node.dev.is_handle(*endpoint) && node.dev.pinned(*peer) {
                    self.violations.push(format!(
                        "{now} n{id}: relay handle written for n{peer} while pinned"
                    ));
                }
            }
            Action::SendInBand { to, msg } => {
                let proof = matches!(
                    msg,
                    InBand::Probe { step: 1.., .. } | InBand::Commit { .. } | InBand::CommitAck { .. }
                );
                let real = node.dev.endpoint(*to).is_some_and(|ep| !node.dev.is_handle(ep));
                if proof && !(node.dev.pinned(*to) && real) {
                    self.violations.push(format!(
                        "{now} n{id}: {msg:?} to n{to} without a pin on a real endpoint"
                    ));
                }
                if let InBand::Probe {
                    txid,
                    round,
                    step: step @ 1..,
                } = *msg
                {
                    if self.given_up.contains(&(id, round, step)) {
                        self.violations.push(format!(
                            "{now} n{id}: Probe of step {step} after n{to} gave the step up"
                        ));
                    }
                    self.stepped.insert((id, txid), (round, step));
                }
                let mut bytes = Vec::new();
                if inband::encode(msg, &mut bytes).is_ok() {
                    node.dev.send(*to, Payload::InBand(bytes));
                }
            }
            Action::Pin { peer } => node.dev.pin(*peer),
            Action::Unpin { peer } => node.dev.unpin(*peer),
            Action::SetKeepalive { .. } | Action::Resolve { .. } => {}
        }
        if let Some(op) = action.peer_op() {
            let _ = now_or_never(hopak_core::WgBackend::apply(&mut node.dev, &[op]));
        }
    }

    /// Sends what a node's device put out, hands the node what it delivered, and schedules its deadlines.
    fn settle(&mut self, id: NodeId) {
        let now = self.now;
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let out = node.dev.take_out();
        let delivered = node.dev.take_delivered();
        for datagram in out {
            if let Some(hop) = self.net.route(now, id, &datagram) {
                self.push(
                    now.saturating_add(hop.delay),
                    Ev::Arrive {
                        to: hop.to,
                        wire: hop.wire,
                    },
                );
            }
        }
        for delivery in delivered {
            match delivery {
                Delivery::InBand { from, bytes } => {
                    if let Ok(msg) = inband::decode(&bytes) {
                        // A fallback `Probe` names a stepped probe of the receiver: that step is given up.
                        if let InBand::Probe {
                            txid,
                            round: 1..,
                            step: 0,
                        } = msg
                            && let Some((round, step)) = self.stepped.get(&(id, txid)).copied()
                        {
                            self.given_up.insert((id, round, step));
                        }
                        self.feed(id, Event::InBand { from, msg });
                    }
                }
                Delivery::App { flow, seq } => {
                    if let Some(flow) = usize::try_from(flow).ok().and_then(|f| self.flows.get_mut(f)) {
                        flow.received.entry(seq).or_insert(now);
                    }
                }
            }
        }
        self.schedule(id);
        self.record_states(id);
    }

    fn schedule(&mut self, id: NodeId) {
        let now = self.now;
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let mut pushes = Vec::new();
        if let Some(at) = node.pm.next_deadline().map(|at| at.max(now)) {
            if at == now {
                if node.spin.0 == now {
                    node.spin.1 += 1;
                } else {
                    node.spin = (now, 1);
                }
                if node.spin.1 > SPIN_LIMIT {
                    self.violations
                        .push(format!("{now} n{id}: the path manager's deadline does not move"));
                    self.stuck = true;
                    return;
                }
            }
            if node.tick.map(|(t, _)| t) != Some(at) {
                node.generation += 1;
                node.tick = Some((at, node.generation));
                pushes.push((
                    at,
                    Ev::Tick {
                        node: id,
                        generation: node.generation,
                    },
                ));
            }
        }
        if let Some(at) = node.dev.next_timer().map(|at| at.max(now))
            && node.timer.map(|(t, _)| t) != Some(at)
        {
            node.generation += 1;
            node.timer = Some((at, node.generation));
            pushes.push((
                at,
                Ev::Timer {
                    node: id,
                    generation: node.generation,
                },
            ));
        }
        for (at, event) in pushes {
            self.push(at, event);
        }
    }

    fn record_states(&mut self, id: NodeId) {
        let now = self.now;
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        for (peer, state) in node.pm.states() {
            if node.states.insert(peer, state) != Some(state) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write on String is infallible"
                )]
                let _ = writeln!(self.trace, "{now} n{id} state n{peer} {state:?}");
            }
        }
    }
}

/// The allowed addresses of `peer` on `me`'s device, as the netmap gives them (DESIGN.md section 7.2): its
/// app addresses, the transport prefix of a relay, and on a relay the peer's transport address in its
/// prefix.
fn allowed(plan: AddressPlan, me: NodeId, relay: bool, peer: NodeId, config: &PathConfig) -> Vec<IpNet> {
    let mut nets = Vec::new();
    if let Ok((v4, v6)) = plan.app(peer) {
        nets.push(IpNet::from(v4));
        nets.push(IpNet::from(v6));
    }
    if config.relays.iter().any(|r| r.node == peer)
        && let Ok(prefix) = plan.ula().transport_prefix(peer)
    {
        nets.push(IpNet::from(prefix));
    }
    if relay && let Ok(own) = plan.ula().transport(me, peer) {
        nets.push(IpNet::from(own));
    }
    nets
}

/// The network a node at `attach` sees: its address on a /24, and the site it is at.
pub fn local_net(attach: Attach) -> LocalNet {
    let (addr, site) = match attach {
        Attach::Public(ip) => (ip, u64::from(u32::from(ip))),
        Attach::Behind { nat, ip } => (ip, 1 + u64::try_from(nat).unwrap_or(0)),
    };
    LocalNet {
        addrs: vec![LocalAddr {
            addr: addr.into(),
            prefix_len: 24,
        }],
        gateways: Vec::new(),
        site: Some(SiteKey::from_bits(site)),
        portmapped: None,
    }
}

/// One line of the trace for an action.
fn describe(action: &Action) -> String {
    match action {
        Action::SetEndpoint { peer, endpoint, .. } => format!("set n{peer} {endpoint}"),
        Action::SetEndpointIf {
            peer,
            expect,
            endpoint,
            ..
        } => format!("set-if n{peer} {expect} -> {endpoint}"),
        Action::SetKeepalive {
            peer, keepalive_s, ..
        } => format!("keepalive n{peer} {keepalive_s}"),
        Action::Pin { peer } => format!("pin n{peer}"),
        Action::Unpin { peer } => format!("unpin n{peer}"),
        Action::SendInBand { to, msg } => format!("send n{to} {msg:?}"),
        Action::Resolve { peer } => format!("resolve n{peer}"),
    }
}
