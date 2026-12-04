//! The mesh as a graph, as this computer sees it: the nodes of the Graph tab of `hopak dash`, the edges
//! between them, how the selection moves, and what is said of a node (DESIGN.md section 15.5).
//!
//! The graph is a pure function of a [`Snapshot`]. Its nodes are this computer, the members it has as
//! peers on `hpk0`, and the devices of the roster (spokes, section 9), each under the hub it connects to.
//! An edge stands only where this computer knows of one: to each of its own peers, as WireGuard reports the
//! peer, and from a device to its hub, seen when that hub is this computer and known from the roster alone
//! otherwise. Two other members may well be peers of each other, but this computer cannot see it, so no such
//! edge is drawn. Open invites are no nodes: they are not computers of the mesh yet.
//!
//! The nodes are kept in the order they are drawn: by layer from the top (this computer; then the members,
//! its own devices and the hubs it has no peer for; then the devices of the other hubs), and from left to
//! right in each layer.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::model::{
    FRESH_S, Field, Lapse, MemberKind, MemberRow, Snapshot, SpokeRow, Tone, bytes, date, duration,
};
use crate::untrusted::printable;

/// Bytes received and sent, as this computer counts them: `(rx, tx)`.
pub(crate) type Counts = (u64, u64);

/// The throughput of each peer over the last interval, by public key, as the dashboard measures it between
/// two statuses.
pub(crate) type Rates = BTreeMap<String, Counts>;

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    /// The computer the dashboard runs on.
    This,
    /// Another member: a computer that runs hopak.
    Member,
    /// A phone, tablet or laptop on the WireGuard app: a spoke.
    Device,
}

/// Which node a node is, kept across refreshes so that the selection stays on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeKey {
    kind: NodeKind,
    node_id: Option<u64>,
    name: Option<String>,
}

/// How this computer knows of the edge from a node to the node above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    /// The node is a peer of this computer: seconds since its last handshake, as WireGuard reports it;
    /// none before the first.
    Seen(Option<u64>),
    /// Only the roster says so: a device, and a hub that is not this computer.
    Roster,
}

/// How an edge reads, from the least alive to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LinkState {
    /// Known from the roster alone.
    Roster,
    /// No handshake yet.
    Never,
    /// The last handshake is older than [`FRESH_S`].
    Stale,
    /// The last handshake is at most [`FRESH_S`] old.
    Fresh,
}

impl Link {
    /// How the edge reads.
    pub(crate) fn state(self) -> LinkState {
        match self {
            Self::Seen(Some(age)) if age <= FRESH_S => LinkState::Fresh,
            Self::Seen(Some(_)) => LinkState::Stale,
            Self::Seen(None) => LinkState::Never,
            Self::Roster => LinkState::Roster,
        }
    }
}

/// What the status says of a node beyond its place in the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Facts {
    /// This computer, with its roles, escaped.
    This {
        /// Its roles, as the status gives them.
        roles: String,
    },
    /// A member that is a peer of this computer.
    Member(MemberRow),
    /// A device of the roster.
    Device(SpokeRow),
    /// A hub the roster names for a device, which is no peer of this computer: the status says nothing
    /// more of it.
    Unseen,
}

/// A node of the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    /// Which node it is, across refreshes.
    pub(crate) key: NodeKey,
    /// Its name, as the agent sent it: the commands take it as an argument.
    pub(crate) name: Option<String>,
    /// Its node id.
    pub(crate) id: Option<u64>,
    /// 0 for this computer, 1 below it, 2 for the devices of the other hubs.
    pub(crate) layer: usize,
    /// The node it hangs from. A hub that is no peer of this computer hangs from this computer without an
    /// edge, so that moving up from it leads somewhere.
    pub(crate) parent: Option<usize>,
    /// The nodes that hang from it, from left to right.
    pub(crate) children: Vec<usize>,
    /// The edge to its parent, where this computer knows of one.
    pub(crate) link: Option<Link>,
    /// Whether it is the coordinator host.
    pub(crate) coordinator: bool,
    /// How many devices of the roster connect through it.
    pub(crate) devices: usize,
    /// Whether it is a hub: the coordinator host, the gateway of a device, or this computer by its roles.
    pub(crate) hub: bool,
    /// Its mesh IPv4 address: from its peer's allowed addresses here, or by the address plan.
    pub(crate) v4: Option<Ipv4Addr>,
    /// Its mesh IPv6 address, the same way.
    pub(crate) v6: Option<Ipv6Addr>,
    /// What this computer received from it and sent to it, over its peer here; for this computer, over both
    /// interfaces. None without a peer here.
    pub(crate) totals: Option<Counts>,
    /// The same per second over the last interval; none before a second status, or without a peer here.
    pub(crate) rate: Option<Counts>,
    /// What else the status says of it.
    pub(crate) facts: Facts,
}

impl Node {
    /// What the node is.
    pub(crate) fn kind(&self) -> NodeKind {
        self.key.kind
    }

    /// Its name as shown, escaped; its node id when the status names it not.
    pub(crate) fn label(&self) -> String {
        match (&self.name, self.id) {
            (Some(name), _) => printable(name).into_owned(),
            (None, Some(node)) => format!("node {node}"),
            (None, None) => "unknown".to_owned(),
        }
    }

    /// How its edge reads; `None` without one.
    pub(crate) fn state(&self) -> Option<LinkState> {
        self.link.map(Link::state)
    }

    /// Whether its edge carries traffic now: bytes moved over the last interval.
    pub(crate) fn live(&self) -> bool {
        self.link.is_some() && self.rate.is_some_and(|(rx, tx)| rx > 0 || tx > 0)
    }

    /// Its totals in a line: `↑ TX ↓ RX`, as this computer counts them.
    pub(crate) fn totals_line(&self) -> Option<String> {
        self.totals
            .map(|(rx, tx)| format!("↑ {} ↓ {}", bytes(tx), bytes(rx)))
    }

    /// Its throughput in a line, per second.
    pub(crate) fn rate_line(&self) -> Option<String> {
        self.rate
            .map(|(rx, tx)| format!("↑ {}/s ↓ {}/s", bytes(tx), bytes(rx)))
    }

    /// Whether this computer has no peer for it, so that no traffic of it can be seen here.
    pub(crate) fn unseen_here(&self) -> bool {
        matches!(self.link, Some(Link::Roster)) || matches!(self.facts, Facts::Unseen)
    }

    /// The short line under its name: what it is, or what needs a look.
    pub(crate) fn caption(&self) -> (String, Tone) {
        match &self.facts {
            Facts::This { .. } if self.hub => ("this computer · hub".to_owned(), Tone::Good),
            Facts::This { .. } => ("this computer".to_owned(), Tone::Good),
            Facts::Member(_) | Facts::Unseen if self.hub => ("hub".to_owned(), Tone::Plain),
            Facts::Member(_) | Facts::Unseen => ("member".to_owned(), Tone::Dim),
            Facts::Device(row) => match row.lapse {
                Lapse::Past => ("expired".to_owned(), Tone::Bad),
                Lapse::In { days, soon: true } => (format!("device {days} d"), Tone::Soon),
                Lapse::In { soon: false, .. } | Lapse::Never if row.standing == "withheld" => {
                    ("withheld".to_owned(), Tone::Warn)
                }
                Lapse::In { soon: false, .. } | Lapse::Never => ("device".to_owned(), Tone::Dim),
            },
        }
    }
}

/// The graph: its nodes in the order they are drawn, this computer first. Empty for a computer in no mesh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Graph {
    /// The nodes.
    pub(crate) nodes: Vec<Node>,
}

/// A move of the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Move {
    /// To the node on the left in the same layer.
    Left,
    /// To the node on the right in the same layer.
    Right,
    /// To the node it hangs from.
    Up,
    /// To the first node that hangs from it.
    Down,
    /// To the next node of all, round the graph.
    Next,
    /// To the previous node of all, round the graph.
    Previous,
    /// To this computer.
    First,
    /// To the last node.
    Last,
}

/// The selected node, and the node it hangs from, to fall back on when it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selection {
    key: NodeKey,
    parent: Option<NodeKey>,
}

/// A node before it has its place.
struct Draft {
    key: NodeKey,
    name: Option<String>,
    layer: usize,
    parent: Option<usize>,
    link: Option<Link>,
    facts: Facts,
}

impl Graph {
    /// The graph of a status, as this computer sees the mesh, with the throughput of each peer over the last
    /// interval when there is one.
    pub(crate) fn build(snapshot: &Snapshot, rates: Option<&Rates>) -> Self {
        if !snapshot.initialised {
            return Self::default();
        }
        let own = snapshot.node_id;
        let members: Vec<&MemberRow> = snapshot
            .members
            .iter()
            .filter(|row| row.kind == MemberKind::Member)
            .collect();
        let is_member = |id: Option<u64>| id.is_some() && members.iter().any(|row| row.node_id == id);
        let is_own = |id: Option<u64>| id.is_some() && id == own;
        // The hubs the roster names for devices that are neither this computer nor a peer of it, in the
        // order the roster first names them.
        let mut unseen: Vec<Option<u64>> = Vec::new();
        for gateway in snapshot.spokes.iter().map(|row| row.gateway) {
            if !is_own(gateway) && !is_member(gateway) && !unseen.contains(&gateway) {
                unseen.push(gateway);
            }
        }
        let device = |row: &SpokeRow, layer: usize, parent: usize, link: Link| Draft {
            key: NodeKey {
                kind: NodeKind::Device,
                node_id: row.node_id,
                name: row.name.clone(),
            },
            name: row.name.clone(),
            layer,
            parent: Some(parent),
            link: Some(link),
            facts: Facts::Device(row.clone()),
        };
        let mut drafts = vec![Draft {
            key: NodeKey {
                kind: NodeKind::This,
                node_id: own,
                name: snapshot.name.clone(),
            },
            name: snapshot.name.clone(),
            layer: 0,
            parent: None,
            link: None,
            facts: Facts::This {
                roles: snapshot.roles.clone(),
            },
        }];
        for row in &members {
            drafts.push(Draft {
                key: NodeKey {
                    kind: NodeKind::Member,
                    node_id: row.node_id,
                    name: row.name.clone(),
                },
                name: row.name.clone(),
                layer: 1,
                parent: Some(0),
                link: Some(Link::Seen(row.handshake_age_s)),
                facts: Facts::Member((*row).clone()),
            });
        }
        for row in snapshot.spokes.iter().filter(|row| is_own(row.gateway)) {
            drafts.push(device(row, 1, 0, Link::Seen(row.handshake_age_s)));
        }
        for gateway in &unseen {
            drafts.push(Draft {
                key: NodeKey {
                    kind: NodeKind::Member,
                    node_id: *gateway,
                    name: None,
                },
                name: None,
                layer: 1,
                parent: Some(0),
                link: None,
                facts: Facts::Unseen,
            });
        }
        // The devices of the other hubs, under them: a member's by its node id, an unseen hub's by the
        // gateway the roster names, which may be none.
        let hubs: Vec<(usize, Option<u64>, bool)> = drafts
            .iter()
            .enumerate()
            .filter_map(|(index, draft)| match draft.facts {
                Facts::Member(_) => Some((index, draft.key.node_id, false)),
                Facts::Unseen => Some((index, draft.key.node_id, true)),
                Facts::This { .. } | Facts::Device(_) => None,
            })
            .collect();
        for (index, id, unseen) in hubs {
            for row in snapshot
                .spokes
                .iter()
                .filter(|row| row.gateway == id && (unseen || id.is_some()))
            {
                drafts.push(device(row, 2, index, Link::Roster));
            }
        }
        Self::place(drafts, snapshot, rates)
    }

    /// A node's mesh addresses, and what this computer received from it and sent to it, in all and per
    /// second.
    fn measure(
        facts: &Facts,
        id: Option<u64>,
        snapshot: &Snapshot,
        rates: Option<&Rates>,
    ) -> (Option<Ipv4Addr>, Option<Ipv6Addr>, Option<Counts>, Option<Counts>) {
        let (allowed, totals, key) = match facts {
            Facts::Member(row) => (
                &row.allowed_ips[..],
                row.rx_bytes.zip(row.tx_bytes),
                row.key.as_deref(),
            ),
            Facts::Device(row) => (
                &row.allowed_ips[..],
                row.rx_bytes.zip(row.tx_bytes),
                row.key.as_deref(),
            ),
            Facts::This { .. } => {
                let sum = |sum: Counts, device: &super::model::DeviceSummary| {
                    (
                        sum.0.saturating_add(device.rx_bytes),
                        sum.1.saturating_add(device.tx_bytes),
                    )
                };
                let totals =
                    (!snapshot.devices.is_empty()).then(|| snapshot.devices.iter().fold((0, 0), sum));
                (&[][..], totals, None)
            }
            Facts::Unseen => (&[][..], None, None),
        };
        let (plan4, plan6) = snapshot.plan_addresses(id);
        let (v4, v6) = mesh_addresses(allowed, snapshot);
        let rate = match facts {
            Facts::This { .. } => rates.map(|rates| {
                rates.values().fold((0, 0), |sum: Counts, (rx, tx)| {
                    (sum.0.saturating_add(*rx), sum.1.saturating_add(*tx))
                })
            }),
            Facts::Member(_) | Facts::Device(_) | Facts::Unseen => {
                key.and_then(|key| rates?.get(key)).copied()
            }
        };
        (v4.or(plan4), v6.or(plan6), totals, rate)
    }

    /// Gives each draft its children, its hub marks, its addresses and its traffic.
    fn place(drafts: Vec<Draft>, snapshot: &Snapshot, rates: Option<&Rates>) -> Self {
        let mut nodes: Vec<Node> = drafts
            .into_iter()
            .map(|draft| {
                let id = draft.key.node_id;
                let coordinator = id.is_some() && id == snapshot.coordinator_node;
                let devices = match draft.facts {
                    Facts::Device(_) => 0,
                    Facts::This { .. } | Facts::Member(_) if id.is_none() => 0,
                    Facts::This { .. } | Facts::Member(_) | Facts::Unseen => {
                        snapshot.spokes.iter().filter(|row| row.gateway == id).count()
                    }
                };
                let serves = |roles: &str| roles.contains("gateway") || roles.contains("coordinator");
                let by_roles = match &draft.facts {
                    Facts::This { roles } => serves(roles),
                    Facts::Member(row) => row.roles.as_deref().is_some_and(serves),
                    Facts::Device(_) | Facts::Unseen => false,
                };
                let hub = match draft.facts {
                    Facts::Device(_) => false,
                    Facts::Unseen => true,
                    Facts::This { .. } | Facts::Member(_) => coordinator || devices > 0 || by_roles,
                };
                let (v4, v6, totals, rate) = Self::measure(&draft.facts, id, snapshot, rates);
                Node {
                    key: draft.key,
                    name: draft.name,
                    id,
                    layer: draft.layer,
                    parent: draft.parent,
                    children: Vec::new(),
                    link: draft.link,
                    coordinator,
                    devices,
                    hub,
                    v4,
                    v6,
                    totals,
                    rate,
                    facts: draft.facts,
                }
            })
            .collect();
        for index in 0..nodes.len() {
            let parent = nodes.get(index).and_then(|node| node.parent);
            if let Some(parent) = parent.and_then(|parent| nodes.get_mut(parent)) {
                parent.children.push(index);
            }
        }
        Self { nodes }
    }

    /// The node at `at`.
    pub(crate) fn node(&self, at: usize) -> Option<&Node> {
        self.nodes.get(at)
    }

    /// Where the selection goes from `at`. It stays where a move leads nowhere.
    pub(crate) fn step(&self, at: usize, to: Move) -> usize {
        let Some(last) = self.nodes.len().checked_sub(1) else {
            return 0;
        };
        let at = at.min(last);
        let layer = |index: usize| self.nodes.get(index).map(|node| node.layer);
        let same_layer = |index: usize| layer(index) == layer(at);
        match to {
            Move::Left => at.checked_sub(1).filter(|index| same_layer(*index)),
            Move::Right => Some(at + 1).filter(|index| *index <= last && same_layer(*index)),
            Move::Up => self.nodes.get(at).and_then(|node| node.parent),
            Move::Down => self.nodes.get(at).and_then(|node| node.children.first().copied()),
            Move::Next => Some(if at == last { 0 } else { at + 1 }),
            Move::Previous => Some(at.checked_sub(1).unwrap_or(last)),
            Move::First => Some(0),
            Move::Last => Some(last),
        }
        .unwrap_or(at)
    }

    /// The selection of the node at `at`, to find it again in the next graph.
    pub(crate) fn selection(&self, at: usize) -> Option<Selection> {
        let node = self.nodes.get(at)?;
        Some(Selection {
            key: node.key.clone(),
            parent: node
                .parent
                .and_then(|parent| self.nodes.get(parent))
                .map(|parent| parent.key.clone()),
        })
    }

    /// Where the node of a selection made in an earlier graph is in this one, if it is in it.
    pub(crate) fn position(&self, selection: &Selection) -> Option<usize> {
        self.index_of(&selection.key)
    }

    fn index_of(&self, key: &NodeKey) -> Option<usize> {
        self.nodes.iter().position(|node| node.key == *key)
    }

    /// Where a selection made in an earlier graph is in this one: on its node, or on the node it hung from
    /// when it is gone, or on this computer when both are.
    pub(crate) fn find(&self, selection: Option<&Selection>) -> usize {
        selection
            .and_then(|selection| {
                self.index_of(&selection.key)
                    .or_else(|| selection.parent.as_ref().and_then(|parent| self.index_of(parent)))
            })
            .unwrap_or(0)
    }

    /// The hub a device connects to, when the graph has it.
    fn parent_of(&self, node: &Node) -> Option<&Node> {
        node.parent.and_then(|parent| self.nodes.get(parent))
    }

    /// What its hub is called, in a few words.
    fn hub_words(&self, node: &Node) -> String {
        match self.parent_of(node) {
            Some(hub) if hub.kind() == NodeKind::This => format!("{} (this computer)", hub.label()),
            Some(hub) => hub.label(),
            None => "an unknown hub".to_owned(),
        }
    }

    /// The node's roles in words: this computer's as the status gives them, another's as far as this
    /// computer can tell (the status gives no other member's roles).
    fn roles(node: &Node) -> String {
        let mut roles = Vec::new();
        // The agent joins role names with `+` and writes `none` for none; tests and older agents use `,`.
        let own = match &node.facts {
            Facts::This { roles } => Some(roles.as_str()),
            Facts::Member(row) => row.roles.as_deref(),
            Facts::Device(_) | Facts::Unseen => None,
        };
        if let Some(own) = own {
            if !matches!(own, "" | "-" | "none") {
                roles.push(own.replace(['+', ','], ", "));
            }
        } else {
            if node.coordinator {
                roles.push("coordinator".to_owned());
            }
            if node.devices > 0 {
                roles.push("gateway".to_owned());
            }
        }
        let mut words = roles.join(", ");
        if node.devices > 0 {
            let _infallible = write!(words, "; {} device(s) connect through it", node.devices);
        }
        match (words.is_empty(), node.hub) {
            (true, _) => "-".to_owned(),
            (false, true) => format!("hub: {words}"),
            (false, false) => words,
        }
    }

    /// The node's last handshake in words.
    fn seen(node: &Node) -> (String, Tone) {
        match node.link {
            Some(Link::Seen(Some(age))) => {
                let tone = if age <= FRESH_S { Tone::Good } else { Tone::Warn };
                (format!("{} ago", duration(age)), tone)
            }
            Some(Link::Seen(None)) => ("never".to_owned(), Tone::Bad),
            Some(Link::Roster) => (
                "not seen from here: only the roster tells of it".to_owned(),
                Tone::Dim,
            ),
            None if node.kind() == NodeKind::This => ("-".to_owned(), Tone::Dim),
            None => ("not a peer of this computer".to_owned(), Tone::Dim),
        }
    }

    /// What the details pop-up says of the node at `at`.
    pub(crate) fn fields(&self, at: usize) -> Vec<Field> {
        let Some(node) = self.nodes.get(at) else {
            return Vec::new();
        };
        let field = |label: &'static str, value: String, tone: Tone| Field { label, value, tone };
        let what = match &node.facts {
            Facts::This { .. } => "this computer: the one this dashboard runs on",
            Facts::Member(_) => "member: a computer that runs hopak",
            Facts::Unseen => "member: a hub this computer has no peer for",
            Facts::Device(_) => "device: a phone, tablet or laptop (WireGuard app)",
        };
        let mut fields = vec![field("what", what.to_owned(), Tone::Plain)];
        if node.kind() != NodeKind::Device {
            fields.push(field("roles", Self::roles(node), Tone::Plain));
        }
        fields.push(field(
            "node",
            node.id.map_or_else(|| "-".to_owned(), |id| id.to_string()),
            Tone::Accent,
        ));
        let shown = |address: Option<String>| address.unwrap_or_else(|| "-".to_owned());
        fields.push(field(
            "IPv4",
            shown(node.v4.map(|v4| v4.to_string())),
            Tone::Accent,
        ));
        fields.push(field(
            "IPv6",
            shown(node.v6.map(|v6| v6.to_string())),
            Tone::Accent,
        ));
        let (allowed, endpoint) = match &node.facts {
            Facts::Member(row) => (Some(&row.allowed_ips), row.endpoint.as_deref()),
            Facts::Device(row) => (Some(&row.allowed_ips), row.endpoint.as_deref()),
            Facts::This { .. } | Facts::Unseen => (None, None),
        };
        if let Some(allowed) = allowed.filter(|_| !node.unseen_here()) {
            let allowed = if allowed.is_empty() {
                "-".to_owned()
            } else {
                printable(&allowed.join(", ")).into_owned()
            };
            fields.push(field("allowed IPs", allowed, Tone::Plain));
        }
        if node.kind() != NodeKind::This {
            let endpoint = endpoint.map_or_else(|| "-".to_owned(), |at| printable(at).into_owned());
            fields.push(field("endpoint", endpoint, Tone::Plain));
            let (seen, tone) = Self::seen(node);
            fields.push(field("handshake", seen, tone));
        }
        Self::traffic_fields(node, &mut fields);
        match &node.facts {
            Facts::Member(row) => {
                let (sync, tone) = match row.session {
                    Some(true) => ("live: it swaps roster news with this computer", Tone::Good),
                    Some(false) => ("no session", Tone::Warn),
                    None => ("-", Tone::Dim),
                };
                fields.push(field("roster sync", sync.to_owned(), tone));
            }
            Facts::Device(row) => self.device_fields(node, row, &mut fields),
            Facts::This { .. } | Facts::Unseen => {}
        }
        fields
    }

    /// What this computer sent to the node and received from it, in all and now, in plain words beside TX
    /// and RX.
    fn traffic_fields(node: &Node, fields: &mut Vec<Field>) {
        let field = |label: &'static str, value: String, tone: Tone| Field { label, value, tone };
        let Some((rx, tx)) = node.totals else {
            let unknown = if node.unseen_here() {
                "no traffic seen here: no peer for it"
            } else {
                "-"
            };
            fields.push(field("traffic", unknown.to_owned(), Tone::Dim));
            return;
        };
        let over = if node.kind() == NodeKind::This {
            " over both interfaces"
        } else {
            ""
        };
        let now = |count: Option<u64>| {
            count.map_or_else(
                || ", now: after the next refresh".to_owned(),
                |count| format!(", now {}/s", bytes(count)),
            )
        };
        fields.push(field(
            "sent ↑ TX",
            format!("{} in all{over}{}", bytes(tx), now(node.rate.map(|rate| rate.1))),
            Tone::Plain,
        ));
        fields.push(field(
            "received ↓ RX",
            format!("{} in all{over}{}", bytes(rx), now(node.rate.map(|rate| rate.0))),
            Tone::Plain,
        ));
    }

    fn device_fields(&self, node: &Node, row: &SpokeRow, fields: &mut Vec<Field>) {
        let field = |label: &'static str, value: String, tone: Tone| Field { label, value, tone };
        fields.push(field("connects to", self.hub_words(node), Tone::Accent));
        let renewed = row.renewals.unwrap_or(0);
        let (expires, tone) = match (row.lapse, row.not_after) {
            (Lapse::Never, _) => (format!("never (renewed {renewed} time(s))"), Tone::Warn),
            (Lapse::Past, _) => (
                format!("expired: renew it to let it connect again (renewed {renewed} time(s))"),
                Tone::Bad,
            ),
            (Lapse::In { days, soon }, at) => {
                let on = at.map_or_else(String::new, |at| format!(" on {} (UTC)", date(at)));
                (
                    format!("in {days} d{on}, renewed {renewed} time(s)"),
                    if soon { Tone::Soon } else { Tone::Plain },
                )
            }
        };
        fields.push(field("expires", expires, tone));
        fields.push(field(
            "internet",
            if row.exit {
                format!("through {}: all its traffic goes there", self.hub_words(node))
            } else {
                "no: it reaches the mesh only".to_owned()
            },
            Tone::Plain,
        ));
        if self
            .parent_of(node)
            .is_some_and(|hub| hub.kind() == NodeKind::This)
        {
            let (here, tone) = match (row.installed, row.psk_held) {
                (true, _) => ("yes: it can connect through this computer", Tone::Good),
                (false, false) => ("no: this computer misses its preshared key", Tone::Warn),
                (false, true) => ("no: it has expired or is withheld", Tone::Warn),
            };
            fields.push(field("on this hub", here.to_owned(), tone));
        }
    }

    /// The one line under the graph: the selected node in a few words, each with its tone; its addresses
    /// and its traffic first, so that a narrow screen shows them.
    pub(crate) fn summary(&self, at: usize) -> Vec<(String, Tone)> {
        let Some(node) = self.nodes.get(at) else {
            return Vec::new();
        };
        let mut parts = vec![(node.label(), Tone::Plain)];
        if let Some(v4) = node.v4 {
            parts.push((v4.to_string(), Tone::Accent));
        }
        match (node.totals_line(), node.unseen_here()) {
            (Some(totals), _) => parts.push((totals, Tone::Plain)),
            (None, true) => parts.push(("no traffic seen here".to_owned(), Tone::Dim)),
            (None, false) => {}
        }
        if let Some(rate) = node.rate_line() {
            parts.push((rate, if node.live() { Tone::Good } else { Tone::Dim }));
        }
        let (caption, tone) = node.caption();
        parts.push((caption, tone));
        if let Some(v6) = node.v6 {
            parts.push((v6.to_string(), Tone::Accent));
        }
        let endpoint = match &node.facts {
            Facts::Member(row) => row.endpoint.as_deref(),
            Facts::Device(row) => row.endpoint.as_deref(),
            Facts::This { .. } | Facts::Unseen => None,
        };
        if let Some(endpoint) = endpoint {
            parts.push((format!("from {}", printable(endpoint)), Tone::Plain));
        }
        match &node.facts {
            Facts::This { .. } => {
                let peers = node
                    .children
                    .iter()
                    .filter_map(|child| self.nodes.get(*child))
                    .filter(|child| child.link.is_some())
                    .count();
                parts.push((format!("{peers} peer(s) and device(s) below"), Tone::Dim));
            }
            Facts::Device(_) => parts.push((format!("via {}", self.hub_words(node)), Tone::Dim)),
            Facts::Member(_) | Facts::Unseen => {}
        }
        match node.link {
            Some(Link::Seen(Some(age))) => {
                let tone = if age <= FRESH_S { Tone::Good } else { Tone::Warn };
                parts.push((format!("handshake {} ago", duration(age)), tone));
            }
            Some(Link::Seen(None)) => parts.push(("never a handshake".to_owned(), Tone::Bad)),
            Some(Link::Roster) => parts.push(("from the roster only".to_owned(), Tone::Dim)),
            None if node.kind() == NodeKind::This => {}
            None => parts.push(("not a peer here".to_owned(), Tone::Dim)),
        }
        parts
    }
}

/// The mesh addresses among a peer's allowed addresses: its one IPv4 and one IPv6 host address, inside the
/// mesh's prefixes where the status gives them, so that a route a gateway carries is not taken for one.
fn mesh_addresses(allowed: &[String], snapshot: &Snapshot) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let hosts = allowed.iter().filter_map(|entry| {
        let (address, length) = entry.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        match (address, length) {
            (IpAddr::V4(_), "32") | (IpAddr::V6(_), "128") => Some(address),
            _ => None,
        }
    });
    let mut v4 = None;
    let mut v6 = None;
    for address in hosts {
        match address {
            IpAddr::V4(address) if snapshot.mesh4.is_none_or(|mesh4| mesh4.contains(address)) => {
                v4 = v4.or(Some(address));
            }
            IpAddr::V6(address) if snapshot.ula.is_none_or(|ula| ula.prefix().contains(address)) => {
                v6 = v6.or(Some(address));
            }
            IpAddr::V4(_) | IpAddr::V6(_) => {}
        }
    }
    (v4, v6)
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;
    use crate::dash::model::tests::hub;

    fn names(graph: &Graph) -> Vec<String> {
        graph.nodes.iter().map(Node::label).collect()
    }

    /// The hub of `model::tests::hub` with one more device, `laptop`, on another gateway that is no peer of
    /// it (node 5), and `box2` the gateway of a `watch`.
    pub(crate) fn wider_hub() -> serde_json::Value {
        let mut status = hub();
        let spokes = status["spokes"].as_array_mut().unwrap();
        spokes.push(
            json!({ "node_id": 12, "name": "laptop", "gateway": 5, "days_left": 90,
                             "standing": "active", "renewals": 0 }),
        );
        spokes.push(
            json!({ "node_id": 13, "name": "watch", "gateway": 2, "days_left": 90,
                             "standing": "active", "renewals": 2 }),
        );
        status
    }

    /// A member is a hub by the roles its peer carries, with or without devices of its own; `none` is none.
    #[test]
    fn a_member_with_a_gateway_or_coordinator_role_is_a_hub_by_its_roles() {
        let with = |roles: &str| {
            let mut status = hub();
            for peer in status["netmap"]["peers"].as_array_mut().unwrap() {
                if peer["name"] == "box2" {
                    peer["roles"] = json!(roles);
                }
            }
            let graph = Graph::build(&Snapshot::read(&status), None);
            let at = graph
                .nodes
                .iter()
                .position(|node| node.label() == "box2")
                .unwrap();
            let roles = graph
                .fields(at)
                .into_iter()
                .find(|field| field.label == "roles")
                .unwrap();
            (graph.nodes[at].hub, roles.value)
        };
        assert_eq!(with("relay+gateway"), (true, "hub: relay, gateway".to_owned()));
        assert_eq!(with("coordinator"), (true, "hub: coordinator".to_owned()));
        assert_eq!(with("none"), (false, "-".to_owned()));
    }

    #[test]
    fn a_hub_sees_its_member_its_devices_and_the_devices_of_other_hubs_from_the_roster() {
        let graph = Graph::build(&Snapshot::read(&wider_hub()), None);
        assert_eq!(
            names(&graph),
            ["hub", "box2", "phone", "tablet", "node 5", "watch", "laptop"]
        );
        let layers: Vec<usize> = graph.nodes.iter().map(|node| node.layer).collect();
        assert_eq!(layers, [0, 1, 1, 1, 1, 2, 2]);
        let parents: Vec<Option<usize>> = graph.nodes.iter().map(|node| node.parent).collect();
        assert_eq!(
            parents,
            [None, Some(0), Some(0), Some(0), Some(0), Some(1), Some(4)]
        );
        let links: Vec<Option<Link>> = graph.nodes.iter().map(|node| node.link).collect();
        assert_eq!(
            links,
            [
                None,
                Some(Link::Seen(Some(42))),
                Some(Link::Seen(Some(900))),
                Some(Link::Seen(None)),
                None,
                Some(Link::Roster),
                Some(Link::Roster),
            ],
            "own peers are seen, other hubs' devices are known from the roster, and no edge is made up"
        );
        let hubs: Vec<bool> = graph.nodes.iter().map(|node| node.hub).collect();
        assert_eq!(hubs, [true, true, false, false, true, false, false]);
        let hub = &graph.nodes[0];
        assert!(hub.coordinator && hub.devices == 2, "{hub:?}");
        assert_eq!(graph.nodes[0].children, [1, 2, 3, 4]);
        assert_eq!(graph.nodes[1].devices, 1, "box2 is the gateway of the watch");
    }

    #[test]
    fn a_member_sees_the_hub_as_a_hub_and_its_devices_from_the_roster_only() {
        let mut status = hub();
        status["node"]["node_id"] = json!(2);
        status["node"]["name"] = json!("box2");
        status["node"]["roles"] = json!("");
        status["coordinator"]["node_id"] = json!(1);
        status["netmap"]["peers"] = json!([
            { "device": "hpk0", "key": "aHViIGtleQ==", "node_id": 1, "name": "hub", "kind": "member",
              "allowed_ips": ["2001:db8::1/128"] }
        ]);
        status["devices"] = json!([{ "device": "hpk0", "peers": [
            { "key": "aHViIGtleQ==", "handshake_age_s": 400, "rx_bytes": 10, "tx_bytes": 20 }
        ] }]);
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(names(&graph), ["box2", "hub", "phone", "tablet"]);
        let box2 = &graph.nodes[0];
        assert!(!box2.hub, "no roles, no devices, not the coordinator");
        let hub = &graph.nodes[1];
        assert!(hub.hub && hub.coordinator, "{hub:?}");
        assert_eq!(hub.state(), Some(LinkState::Stale));
        assert_eq!(graph.nodes[2].state(), Some(LinkState::Roster));
        assert_eq!(graph.nodes[2].parent, Some(1));
    }

    #[test]
    fn a_computer_in_no_mesh_or_alone_has_a_graph_of_its_own() {
        assert_eq!(Graph::build(&Snapshot::read(&json!({})), None), Graph::default());
        let mut status = hub();
        status["netmap"]["peers"] = json!([]);
        status["spokes"] = json!([]);
        status["node"]["roles"] = json!("");
        status["coordinator"]["node_id"] = json!(null);
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(names(&graph), ["hub"]);
        assert!(!graph.nodes[0].hub);
        for to in [
            Move::Left,
            Move::Right,
            Move::Up,
            Move::Down,
            Move::Next,
            Move::Previous,
        ] {
            assert_eq!(graph.step(0, to), 0, "{to:?}");
        }
        assert_eq!(Graph::default().step(3, Move::Next), 0);
    }

    #[test]
    fn an_edge_is_fresh_up_to_three_minutes() {
        assert_eq!(Link::Seen(Some(0)).state(), LinkState::Fresh);
        assert_eq!(Link::Seen(Some(FRESH_S)).state(), LinkState::Fresh);
        assert_eq!(Link::Seen(Some(FRESH_S + 1)).state(), LinkState::Stale);
        assert_eq!(Link::Seen(None).state(), LinkState::Never);
        assert_eq!(Link::Roster.state(), LinkState::Roster);
        assert!(LinkState::Fresh > LinkState::Stale && LinkState::Never > LinkState::Roster);
    }

    #[test]
    fn the_selection_moves_in_layers_up_down_and_round() {
        let graph = Graph::build(&Snapshot::read(&wider_hub()), None);
        // hub; box2 phone tablet node5; watch laptop
        assert_eq!(graph.step(0, Move::Down), 1, "down to the first child");
        assert_eq!(graph.step(1, Move::Right), 2);
        assert_eq!(graph.step(4, Move::Right), 4, "the end of the layer");
        assert_eq!(
            graph.step(1, Move::Left),
            1,
            "the start of the layer, not this computer"
        );
        assert_eq!(graph.step(5, Move::Right), 6, "across hubs within a layer");
        assert_eq!(graph.step(6, Move::Up), 4, "up to its hub");
        assert_eq!(graph.step(4, Move::Down), 6);
        assert_eq!(graph.step(2, Move::Down), 2, "a device has nothing below");
        assert_eq!(graph.step(0, Move::Up), 0);
        assert_eq!(graph.step(6, Move::Next), 0, "round");
        assert_eq!(graph.step(0, Move::Previous), 6, "round the other way");
        assert_eq!(graph.step(3, Move::Last), 6);
        assert_eq!(
            graph.step(99, Move::Left),
            5,
            "an index past the end is the last node"
        );
    }

    #[test]
    fn the_selection_stays_on_its_node_and_falls_back_to_its_hub_when_it_goes() {
        let mut status = wider_hub();
        let graph = Graph::build(&Snapshot::read(&status), None);
        let tablet = graph.selection(3);
        let watch = graph.selection(5);
        // The phone goes: the tablet moves one to the left, and the selection with it.
        status["spokes"].as_array_mut().unwrap().remove(0);
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(graph.find(tablet.as_ref()), 2);
        assert_eq!(graph.nodes[2].label(), "tablet");
        // The watch goes: its hub is selected.
        status["spokes"]
            .as_array_mut()
            .unwrap()
            .retain(|spoke| spoke["name"] != "watch");
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(graph.nodes[graph.find(watch.as_ref())].label(), "box2");
        // The hub goes too: this computer.
        status["netmap"]["peers"] = json!([]);
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(graph.find(watch.as_ref()), 0);
        assert_eq!(graph.find(None), 0);
    }

    #[test]
    fn a_device_says_where_it_connects_when_it_expires_and_what_it_moved() {
        let mut rates = Rates::new();
        rates.insert(
            "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==".to_owned(),
            (2048, 0),
        );
        let graph = Graph::build(&Snapshot::read(&wider_hub()), Some(&rates));
        let phone = graph.fields(2);
        let value = |fields: &[Field], label: &str| {
            fields
                .iter()
                .find(|field| field.label == label)
                .map(|field| field.value.clone())
                .unwrap_or_default()
        };
        assert_eq!(value(&phone, "connects to"), "hub (this computer)");
        assert_eq!(value(&phone, "IPv4"), "100.64.0.10");
        assert_eq!(value(&phone, "allowed IPs"), "100.64.0.10/32");
        assert_eq!(value(&phone, "endpoint"), "203.0.113.5:40000");
        assert_eq!(value(&phone, "handshake"), "15 min ago");
        assert!(value(&phone, "expires").contains("in 180 d on 2027-07-14 (UTC), renewed 1 time(s)"));
        assert_eq!(value(&phone, "sent ↑ TX"), "68.3 KiB in all, now 0 B/s");
        assert_eq!(value(&phone, "received ↓ RX"), "4.7 MiB in all, now 2.0 KiB/s");
        assert_eq!(
            value(&phone, "on this hub"),
            "yes: it can connect through this computer"
        );
        let laptop = graph.fields(6);
        assert_eq!(value(&laptop, "connects to"), "node 5");
        assert_eq!(
            value(&laptop, "handshake"),
            "not seen from here: only the roster tells of it"
        );
        assert_eq!(value(&laptop, "IPv4"), "100.64.0.12", "by the address plan");
        assert_eq!(value(&laptop, "allowed IPs"), "", "no peer here");
        assert!(value(&laptop, "traffic").starts_with("no traffic seen here"));
        assert_eq!(value(&laptop, "on this hub"), "");
        let hub = graph.fields(0);
        assert_eq!(
            value(&hub, "roles"),
            "hub: coordinator, gateway; 2 device(s) connect through it"
        );
        assert_eq!(
            value(&hub, "IPv4"),
            "100.64.0.1",
            "this computer's own, by the address plan"
        );
        assert_eq!(
            value(&hub, "received ↓ RX"),
            "4.7 MiB in all over both interfaces, now 2.0 KiB/s"
        );
        assert_eq!(
            value(&graph.fields(4), "roles"),
            "hub: gateway; 1 device(s) connect through it"
        );
        let summary: Vec<String> = graph.summary(1).into_iter().map(|(text, _)| text).collect();
        assert_eq!(
            summary,
            [
                "box2",
                "100.64.0.2",
                "↑ 1.0 KiB ↓ 2.0 KiB",
                "hub",
                "fd00::2",
                "from 198.51.100.7:51821",
                "handshake 42 s ago"
            ]
        );
    }

    #[test]
    fn traffic_is_counted_from_this_computers_side_and_a_rate_needs_two_statuses() {
        let graph = Graph::build(&Snapshot::read(&hub()), None);
        let box2 = &graph.nodes[1];
        assert_eq!((box2.totals, box2.rate), (Some((2048, 1024)), None));
        assert_eq!(
            box2.totals_line().as_deref(),
            Some("↑ 1.0 KiB ↓ 2.0 KiB"),
            "↑ TX, ↓ RX"
        );
        assert!(!box2.live());
        let this = &graph.nodes[0];
        assert_eq!(
            this.totals,
            Some((2048 + 5_000_000, 1024 + 70_000)),
            "both interfaces"
        );
        assert_eq!(this.rate, None);
        let mut rates = Rates::new();
        rates.insert("Ym94MiBtZXNoIGtleSAgICAgICAgICAgICAgICAgIA==".to_owned(), (0, 0));
        rates.insert(
            "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==".to_owned(),
            (300, 100),
        );
        let graph = Graph::build(&Snapshot::read(&hub()), Some(&rates));
        assert_eq!(graph.nodes[0].rate, Some((300, 100)), "summed over every peer");
        assert_eq!(
            (graph.nodes[1].rate, graph.nodes[1].live()),
            (Some((0, 0)), false)
        );
        assert_eq!(
            (graph.nodes[2].rate, graph.nodes[2].live()),
            (Some((300, 100)), true)
        );
        assert_eq!(graph.nodes[2].rate_line().as_deref(), Some("↑ 100 B/s ↓ 300 B/s"));
        assert_eq!(
            (graph.nodes[3].totals, graph.nodes[3].rate),
            (None, None),
            "the tablet: no peer"
        );
    }
}
