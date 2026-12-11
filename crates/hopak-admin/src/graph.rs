//! Pure sans-IO mesh topology graph builder, throughput delta tracker, and contextual node actions
//! shared identically across Web, TUI (`hopak dash`), iOS, and Android.
//!
//! Layout layers match `bin/hopak/src/dash/graph.rs` and `crates/hopak-web/ui/graph.js`:
//! - **Layer 0:** this hub / computer
//! - **Layer 1:** mesh member peers (`hpk0`), directly attached devices (`hpk-gw0`), and unseen
//!   gateways referenced by other spokes in the signed roster
//! - **Layer 2:** devices connected through sibling/other hubs (roster-only dashed edge)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::perms::{Permission, PermissionSet};
use crate::snapshot::{AdminSnapshot, FRESH_HANDSHAKE_SECS};

/// `(rx_bytes, tx_bytes)` byte counters or per-second rates.
pub type BytePair = (u64, u64);

/// Per-peer throughput rates keyed by canonical rate key (`key:<pub>` or `<dev>:id:<node_id>`).
pub type ThroughputRates = BTreeMap<String, BytePair>;

/// Semantic tone used across Web CSS, TUI Tokyo Night colors, iOS `SwiftUI`, and Android Material3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphTone {
    /// Standard primary value.
    Plain,
    /// Muted / secondary information.
    Dim,
    /// Highlighted identifier or IP address.
    Accent,
    /// Healthy / fresh connection.
    Good,
    /// Needs attention / stale connection.
    Warn,
    /// Expiring soon.
    Soon,
    /// Error / revoked / expired / never connected.
    Bad,
    /// Hub role emphasis.
    Hub,
}

/// Kind of node in [`MeshGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphNodeKind {
    /// Local hub / computer serving the console.
    This,
    /// Mesh member peer on `hpk0`.
    Member,
    /// Unseen gateway hub referenced by roster spokes (not a direct `hpk0` peer).
    Unseen,
    /// Phone, tablet, or laptop spoke device.
    Device,
}

/// Edge visibility state from least alive to freshest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkState {
    /// No direct edge drawn (Layer 0 or unseen hub).
    None,
    /// Known from signed roster only (device behind another hub).
    Roster,
    /// Direct peer with no recorded handshake yet.
    Never,
    /// Direct peer whose last handshake is older than [`FRESH_HANDSHAKE_SECS`].
    Stale,
    /// Direct peer with a fresh handshake (`<= 180s`).
    Fresh,
}

/// Edge descriptor connecting a node to its parent layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum GraphLink {
    /// Direct peer observed on `hpk0` or `hpk-gw0`.
    Seen {
        /// Seconds since the most recent cryptographic handshake, if any.
        age: Option<u64>,
    },
    /// Relationship known from the signed roster alone.
    Roster,
}

impl GraphLink {
    /// Classifies this link into a [`LinkState`].
    pub const fn state(&self) -> LinkState {
        match self {
            Self::Seen { age: Some(s) } if *s <= FRESH_HANDSHAKE_SECS => LinkState::Fresh,
            Self::Seen { age: Some(_) } => LinkState::Stale,
            Self::Seen { age: None } => LinkState::Never,
            Self::Roster => LinkState::Roster,
        }
    }
}

/// Short caption shown below a node's label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCaption {
    /// Short caption text (e.g. `this computer · hub`, `device 14 d`, `expired`).
    pub text: String,
    /// Semantic tone for coloring.
    pub tone: GraphTone,
}

/// Structured key-value detail row for inspecting a selected graph node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphField {
    /// Field label (e.g. `IPv4`, `endpoint`, `handshake`).
    pub label: String,
    /// Formatted display value.
    pub value: String,
    /// Semantic tone.
    pub tone: GraphTone,
    /// Whether the value should render in a monospace font.
    pub mono: bool,
}

/// One segment of the one-line summary strip beneath the topology graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummarySegment {
    /// Text fragment.
    pub text: String,
    /// Semantic tone.
    pub tone: GraphTone,
}

/// Contextual administrative action available on a selected mesh node or table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeActionKind {
    /// Add a new phone, tablet, or laptop spoke QR code.
    AddDevice,
    /// Invite a Linux server / sibling hub into the mesh.
    InviteMember,
    /// Edit this hub's or a peer member's roles, tags, endpoints, and allowed exits.
    EditMember,
    /// Renew a spoke device's expiry.
    RenewDevice,
    /// Toggle a spoke device's internet exit grant.
    ToggleDeviceExit,
    /// Permanently revoke a spoke device.
    RemoveDevice,
    /// Permanently revoke a mesh member.
    RevokeMember,
    /// Confirm an enrolling member's out-of-band fingerprint.
    ConfirmInvite,
    /// Withdraw an unused invitation.
    WithdrawInvite,
}

/// Contextual action descriptor attached to a graph node so Web, TUI, iOS, and Android offer the
/// exact same operations per node kind and permission set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAction {
    /// Action variant.
    pub kind: NodeActionKind,
    /// Human-readable button/menu label.
    pub label: String,
    /// Optional target name prefilled when invoking the action.
    pub target: Option<String>,
    /// Permission required to execute this action.
    pub required_permission: Permission,
    /// Whether this action is destructive and requires explicit confirmation.
    pub destructive: bool,
}

/// One node in the canonical [`MeshGraph`].
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat JSON wire DTO mirroring Web and TUI graph node flags (live, unseen_here, coordinator, hub)"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    /// Positional index in `MeshGraph::nodes`.
    pub index: usize,
    /// Node category.
    pub kind: GraphNodeKind,
    /// Stable identity key preserved across refreshes (`<kind>|<id>|<name>`).
    pub key: String,
    /// Node display label.
    pub label: String,
    /// Raw member/device name for admin commands, if known.
    pub name: Option<String>,
    /// Assigned mesh node ID, if known.
    pub id: Option<u64>,
    /// Topology layer (`0` = this hub, `1` = direct peers & own devices, `2` = other hubs' devices).
    pub layer: usize,
    /// Parent node index (`None` for Layer 0).
    pub parent: Option<usize>,
    /// Direct child node indices, left-to-right.
    pub children: Vec<usize>,
    /// Link to `parent`, if observable or in the roster.
    pub link: Option<GraphLink>,
    /// Classified link state.
    pub state: LinkState,
    /// Whether traffic moved across this link in the latest sample window.
    pub live: bool,
    /// Whether this hub has no direct peer session for this node.
    pub unseen_here: bool,
    /// Whether this node hosts the coordinator.
    pub coordinator: bool,
    /// Count of spoke devices attached to this gateway/hub.
    pub devices: usize,
    /// Whether this node acts as a hub (coordinator, gateway, or serves spokes).
    pub hub: bool,
    /// Assigned mesh roles.
    pub roles: Vec<String>,
    /// Mesh IPv4 address.
    pub v4: Option<String>,
    /// Mesh IPv6 ULA address.
    pub v6: Option<String>,
    /// Cumulative `(rx_bytes, tx_bytes)` counters, if observed here.
    pub totals: Option<BytePair>,
    /// Per-second `(rx_bps, tx_bps)` throughput rates, if two samples have been taken.
    pub rate: Option<BytePair>,
    /// Short status caption.
    pub caption: NodeCaption,
    /// Structured inspection detail fields.
    pub fields: Vec<GraphField>,
    /// One-line summary segments.
    pub summary: Vec<SummarySegment>,
    /// Contextual admin actions available on this node.
    pub actions: Vec<NodeAction>,
}

/// Complete mesh topology graph built from [`AdminSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshGraph {
    /// Ordered graph nodes (Layer 0 first, then Layer 1, then Layer 2).
    pub nodes: Vec<GraphNode>,
}

impl MeshGraph {
    /// Builds the canonical mesh topology graph from `snapshot`, optional throughput `rates`, and
    /// optional caller `permissions` (pass `PermissionSet::FULL` to include all contextual actions).
    #[expect(
        clippy::too_many_lines,
        reason = "sequential 3-layer topology construction (this hub, direct peers/spokes/unseen hubs, remote spokes)"
    )]
    pub fn build(
        snapshot: &AdminSnapshot,
        rates: Option<&ThroughputRates>,
        permissions: PermissionSet,
    ) -> Self {
        if !snapshot.initialised {
            return Self::default();
        }
        let own_id = snapshot.hub_node_id;
        let coord_id = snapshot.coordinator_node_id;

        let is_own = |gw: Option<u64>| gw.is_some() && gw == own_id;
        let is_member =
            |gw: Option<u64>| gw.is_some() && snapshot.peers.iter().any(|peer| peer.node_id == gw);

        let mut unseen_gateways: Vec<(Option<u64>, Option<String>)> = Vec::new();
        for spoke in &snapshot.spokes {
            if !is_own(spoke.gateway)
                && !is_member(spoke.gateway)
                && !unseen_gateways.iter().any(|(id, _)| *id == spoke.gateway)
            {
                unseen_gateways.push((spoke.gateway, spoke.gateway_name.clone()));
            }
        }

        let mut nodes: Vec<GraphNode> = Vec::new();
        let own_devices = snapshot.spokes.iter().filter(|s| is_own(s.gateway)).count();
        let own_hub = is_hub_node(
            GraphNodeKind::This,
            own_id.is_some() && own_id == coord_id,
            own_devices,
            &snapshot.hub_roles,
        );
        let total_rate = rates.map(|map| {
            map.values().fold((0_u64, 0_u64), |(rx, tx), (r, t)| {
                (rx.saturating_add(*r), tx.saturating_add(*t))
            })
        });
        let own_totals = match (snapshot.total_rx_bytes, snapshot.total_tx_bytes) {
            (Some(rx), Some(tx)) => Some((rx, tx)),
            _ => fallback_totals(snapshot, own_id),
        };

        // Layer 0: this hub
        nodes.push(make_node(NodeInput {
            index: 0,
            kind: GraphNodeKind::This,
            name: Some(snapshot.hub_name.clone()),
            id: own_id,
            layer: 0,
            parent: None,
            link: None,
            coordinator: own_id.is_some() && own_id == coord_id,
            devices: own_devices,
            hub: own_hub,
            roles: snapshot.hub_roles.clone(),
            v4: snapshot.hub_app4.clone(),
            v6: snapshot.hub_app6.clone(),
            totals: own_totals,
            rate: total_rate,
            caption: NodeCaption {
                text: if own_hub {
                    "this computer · hub".to_owned()
                } else {
                    "this computer".to_owned()
                },
                tone: GraphTone::Good,
            },
            endpoint: snapshot.spoke_endpoint.clone(),
            path: None,
            path_detail: None,
            allowed_ips: Vec::new(),
            exit_enabled: false,
            standing: None,
            days_left: None,
            hub_label: None,
            permissions,
        }));

        // Layer 1a: mesh peers
        for peer in &snapshot.peers {
            let idx = nodes.len();
            let dev_count = snapshot
                .spokes
                .iter()
                .filter(|s| s.gateway.is_some() && s.gateway == peer.node_id)
                .count();
            let is_coord = peer.node_id.is_some() && peer.node_id == coord_id;
            let hub = is_hub_node(GraphNodeKind::Member, is_coord, dev_count, &peer.roles);
            let link = Some(GraphLink::Seen {
                age: peer.handshake_age_s,
            });
            let rk = peer_rate_key("hpk0", peer.key.as_deref(), peer.node_id);
            let rate = rates.and_then(|m| rk.as_ref().and_then(|k| m.get(k).copied()));
            let totals = match (peer.rx_bytes, peer.tx_bytes) {
                (Some(rx), Some(tx)) => Some((rx, tx)),
                _ => None,
            };
            nodes.push(make_node(NodeInput {
                index: idx,
                kind: GraphNodeKind::Member,
                name: Some(peer.name.clone()),
                id: peer.node_id,
                layer: 1,
                parent: Some(0),
                link,
                coordinator: is_coord,
                devices: dev_count,
                hub,
                roles: peer.roles.clone(),
                v4: peer.app4.clone(),
                v6: peer.app6.clone(),
                totals,
                rate,
                caption: if hub {
                    NodeCaption {
                        text: "hub".to_owned(),
                        tone: GraphTone::Hub,
                    }
                } else {
                    NodeCaption {
                        text: "member".to_owned(),
                        tone: GraphTone::Dim,
                    }
                },
                endpoint: peer.endpoint.clone(),
                path: peer.path.clone(),
                path_detail: peer.path_detail.clone(),
                allowed_ips: peer.allowed_ips.clone(),
                exit_enabled: false,
                standing: None,
                days_left: None,
                hub_label: Some(snapshot.hub_name.clone()),
                permissions,
            }));
        }

        // Layer 1b: spokes directly attached to this hub
        for spoke in &snapshot.spokes {
            if !is_own(spoke.gateway) {
                continue;
            }
            let idx = nodes.len();
            let link = Some(GraphLink::Seen {
                age: spoke.handshake_age_s,
            });
            let rk = peer_rate_key("hpk-gw0", spoke.key.as_deref(), spoke.node_id);
            let rate = rates.and_then(|m| rk.as_ref().and_then(|k| m.get(k).copied()));
            let totals = match (spoke.rx_bytes, spoke.tx_bytes) {
                (Some(rx), Some(tx)) => Some((rx, tx)),
                _ => None,
            };
            nodes.push(make_node(NodeInput {
                index: idx,
                kind: GraphNodeKind::Device,
                name: Some(spoke.name.clone()),
                id: spoke.node_id,
                layer: 1,
                parent: Some(0),
                link,
                coordinator: false,
                devices: 0,
                hub: false,
                roles: Vec::new(),
                v4: spoke.app4.clone(),
                v6: spoke.app6.clone(),
                totals,
                rate,
                caption: spoke_caption(spoke),
                endpoint: spoke.endpoint.clone(),
                path: None,
                path_detail: None,
                allowed_ips: spoke.allowed_ips.clone(),
                exit_enabled: spoke.exit_enabled,
                standing: Some(spoke.standing.clone()),
                days_left: spoke.days_left,
                hub_label: Some(format!("{} (this computer)", snapshot.hub_name)),
                permissions,
            }));
        }

        // Layer 1c: unseen hubs referenced by roster spokes
        for (gw_id, gw_name) in unseen_gateways {
            let idx = nodes.len();
            let dev_count = snapshot.spokes.iter().filter(|s| s.gateway == gw_id).count();
            nodes.push(make_node(NodeInput {
                index: idx,
                kind: GraphNodeKind::Unseen,
                name: gw_name,
                id: gw_id,
                layer: 1,
                parent: Some(0),
                link: None,
                coordinator: gw_id.is_some() && gw_id == coord_id,
                devices: dev_count,
                hub: true,
                roles: Vec::new(),
                v4: None,
                v6: None,
                totals: None,
                rate: None,
                caption: NodeCaption {
                    text: "hub".to_owned(),
                    tone: GraphTone::Hub,
                },
                endpoint: None,
                path: None,
                path_detail: None,
                allowed_ips: Vec::new(),
                exit_enabled: false,
                standing: None,
                days_left: None,
                hub_label: None,
                permissions,
            }));
        }

        // Layer 2: spokes behind other hubs (roster-only edges)
        let other_hubs: Vec<(usize, Option<u64>, bool, String)> = nodes
            .iter()
            .skip(1)
            .filter(|n| matches!(n.kind, GraphNodeKind::Member | GraphNodeKind::Unseen))
            .map(|n| (n.index, n.id, n.kind == GraphNodeKind::Unseen, n.label.clone()))
            .collect();

        for (hub_idx, hub_id, unseen, hub_label) in other_hubs {
            for spoke in &snapshot.spokes {
                if spoke.gateway == hub_id && (unseen || hub_id.is_some()) {
                    let idx = nodes.len();
                    nodes.push(make_node(NodeInput {
                        index: idx,
                        kind: GraphNodeKind::Device,
                        name: Some(spoke.name.clone()),
                        id: spoke.node_id,
                        layer: 2,
                        parent: Some(hub_idx),
                        link: Some(GraphLink::Roster),
                        coordinator: false,
                        devices: 0,
                        hub: false,
                        roles: Vec::new(),
                        v4: spoke.app4.clone(),
                        v6: spoke.app6.clone(),
                        totals: None,
                        rate: None,
                        caption: spoke_caption(spoke),
                        endpoint: None,
                        path: None,
                        path_detail: None,
                        allowed_ips: spoke.allowed_ips.clone(),
                        exit_enabled: spoke.exit_enabled,
                        standing: Some(spoke.standing.clone()),
                        days_left: spoke.days_left,
                        hub_label: Some(hub_label.clone()),
                        permissions,
                    }));
                }
            }
        }

        // Wire children indices deterministically.
        for idx in 0..nodes.len() {
            if let Some(parent_idx) = nodes.get(idx).and_then(|n| n.parent)
                && let Some(parent_node) = nodes.get_mut(parent_idx)
            {
                parent_node.children.push(idx);
            }
        }

        Self { nodes }
    }
}

/// Computes contextual admin actions for a node or entity filtered by `permissions`.
pub fn contextual_actions(
    kind: GraphNodeKind,
    name: Option<&str>,
    exit_enabled: bool,
    permissions: PermissionSet,
) -> Vec<NodeAction> {
    let target = name.map(str::to_owned);
    let mut all = match kind {
        GraphNodeKind::This => vec![
            NodeAction {
                kind: NodeActionKind::AddDevice,
                label: "Add Device (QR)".to_owned(),
                target: None,
                required_permission: Permission::Devices,
                destructive: false,
            },
            NodeAction {
                kind: NodeActionKind::InviteMember,
                label: "Invite Server / Hub".to_owned(),
                target: None,
                required_permission: Permission::Invites,
                destructive: false,
            },
            NodeAction {
                kind: NodeActionKind::EditMember,
                label: "Configure Hub Identity".to_owned(),
                target,
                required_permission: Permission::Nodes,
                destructive: false,
            },
        ],
        GraphNodeKind::Member => vec![
            NodeAction {
                kind: NodeActionKind::EditMember,
                label: "Edit Roles & Endpoints".to_owned(),
                target: target.clone(),
                required_permission: Permission::Nodes,
                destructive: false,
            },
            NodeAction {
                kind: NodeActionKind::RevokeMember,
                label: "Revoke Member".to_owned(),
                target,
                required_permission: Permission::Nodes,
                destructive: true,
            },
        ],
        GraphNodeKind::Unseen => Vec::new(),
        GraphNodeKind::Device => vec![
            NodeAction {
                kind: NodeActionKind::RenewDevice,
                label: "Renew Device".to_owned(),
                target: target.clone(),
                required_permission: Permission::Devices,
                destructive: false,
            },
            NodeAction {
                kind: NodeActionKind::ToggleDeviceExit,
                label: if exit_enabled {
                    "Disable Internet Exit".to_owned()
                } else {
                    "Enable Internet Exit".to_owned()
                },
                target: target.clone(),
                required_permission: Permission::Devices,
                destructive: false,
            },
            NodeAction {
                kind: NodeActionKind::RemoveDevice,
                label: "Revoke Device".to_owned(),
                target,
                required_permission: Permission::Devices,
                destructive: true,
            },
        ],
    };
    all.retain(|action| permissions.contains(action.required_permission));
    all
}

/// Sans-IO throughput delta tracker accepting explicit timestamps (`now_ms`).
#[derive(Debug, Clone, Default)]
pub struct ThroughputTracker {
    prev_counters: Option<ThroughputRates>,
    prev_ms: Option<u64>,
    last_rates: Option<ThroughputRates>,
}

impl ThroughputTracker {
    /// Minimum sample interval (250 ms) before computing new throughput deltas to avoid noisy spikes.
    const MIN_SAMPLE_WINDOW_MS: u64 = 250;

    /// Records a new snapshot sample at `now_ms` and returns per-peer `(rx_bps, tx_bps)` once two
    /// samples are available.
    pub fn sample(&mut self, snapshot: &AdminSnapshot, now_ms: u64) -> Option<&ThroughputRates> {
        let mut current = ThroughputRates::new();
        for peer in &snapshot.peers {
            if let (Some(rk), Some(rx), Some(tx)) = (
                peer_rate_key("hpk0", peer.key.as_deref(), peer.node_id),
                peer.rx_bytes,
                peer.tx_bytes,
            ) {
                current.insert(rk, (rx, tx));
            }
        }
        for spoke in &snapshot.spokes {
            if let (Some(rk), Some(rx), Some(tx)) = (
                peer_rate_key("hpk-gw0", spoke.key.as_deref(), spoke.node_id),
                spoke.rx_bytes,
                spoke.tx_bytes,
            ) {
                current.insert(rk, (rx, tx));
            }
        }
        let Some(prev_ms) = self.prev_ms else {
            self.prev_counters = Some(current);
            self.prev_ms = Some(now_ms);
            self.last_rates = None;
            return None;
        };
        let dt_ms = now_ms.saturating_sub(prev_ms);
        if dt_ms < Self::MIN_SAMPLE_WINDOW_MS {
            return self.last_rates.as_ref();
        }
        let mut rates = ThroughputRates::new();
        if let Some(prev) = &self.prev_counters {
            for (rk, (rx, tx)) in &current {
                if let Some((old_rx, old_tx)) = prev.get(rk) {
                    let drx = u128::from(rx.saturating_sub(*old_rx));
                    let dtx = u128::from(tx.saturating_sub(*old_tx));
                    let denom = u128::from(dt_ms);
                    let rx_bps = u64::try_from(drx.saturating_mul(1000) / denom).unwrap_or(u64::MAX);
                    let tx_bps = u64::try_from(dtx.saturating_mul(1000) / denom).unwrap_or(u64::MAX);
                    rates.insert(rk.clone(), (rx_bps, tx_bps));
                }
            }
        }
        self.prev_counters = Some(current);
        self.prev_ms = Some(now_ms);
        self.last_rates = Some(rates);
        self.last_rates.as_ref()
    }

    /// Resets stored samples.
    pub fn reset(&mut self) {
        self.prev_counters = None;
        self.prev_ms = None;
        self.last_rates = None;
    }
}

/// Formats a byte count cleanly (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if count < 1024 {
        return format!("{count} B");
    }
    let mut scaled_tenths = u128::from(count).saturating_mul(10);
    let mut unit_idx = 0_usize;
    while scaled_tenths >= 10_240 && unit_idx + 1 < UNITS.len() {
        scaled_tenths /= 1024;
        unit_idx += 1;
    }
    let whole = scaled_tenths / 10;
    let frac = scaled_tenths % 10;
    let unit = UNITS.get(unit_idx).copied().unwrap_or("B");
    format!("{whole}.{frac} {unit}")
}

/// Formats a duration in seconds compactly (`12 s`, `5 min`, `3 h`, `14 d`).
pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3_600 {
        format!("{} min", secs / 60)
    } else if secs < 86_400 {
        format!("{} h", secs / 3_600)
    } else {
        format!("{} d", secs / 86_400)
    }
}

fn peer_rate_key(device: &str, key: Option<&str>, node_id: Option<u64>) -> Option<String> {
    if let Some(k) = key {
        return Some(format!("key:{k}"));
    }
    node_id.map(|id| format!("{device}:id:{id}"))
}

fn is_hub_node(kind: GraphNodeKind, coordinator: bool, devices: usize, roles: &[String]) -> bool {
    match kind {
        GraphNodeKind::Device => false,
        GraphNodeKind::Unseen => true,
        GraphNodeKind::This | GraphNodeKind::Member => {
            coordinator || devices > 0 || roles.iter().any(|r| r == "gateway" || r == "coordinator")
        }
    }
}

fn fallback_totals(snapshot: &AdminSnapshot, own_id: Option<u64>) -> Option<BytePair> {
    let mut sum_rx = 0_u64;
    let mut sum_tx = 0_u64;
    let mut found = false;
    for peer in &snapshot.peers {
        if let (Some(rx), Some(tx)) = (peer.rx_bytes, peer.tx_bytes) {
            sum_rx = sum_rx.saturating_add(rx);
            sum_tx = sum_tx.saturating_add(tx);
            found = true;
        }
    }
    for spoke in &snapshot.spokes {
        if spoke.gateway.is_some()
            && spoke.gateway == own_id
            && let (Some(rx), Some(tx)) = (spoke.rx_bytes, spoke.tx_bytes)
        {
            sum_rx = sum_rx.saturating_add(rx);
            sum_tx = sum_tx.saturating_add(tx);
            found = true;
        }
    }
    found.then_some((sum_rx, sum_tx))
}

fn spoke_caption(spoke: &crate::snapshot::AdminSpoke) -> NodeCaption {
    if spoke.standing == "revoked" {
        return NodeCaption {
            text: "revoked".to_owned(),
            tone: GraphTone::Bad,
        };
    }
    if spoke.standing == "lapsed"
        || (!spoke.never_expires && spoke.days_left.is_none() && spoke.not_after.is_some())
    {
        return NodeCaption {
            text: "expired".to_owned(),
            tone: GraphTone::Bad,
        };
    }
    if !spoke.never_expires
        && spoke.expiry_soon
        && let Some(days) = spoke.days_left
    {
        return NodeCaption {
            text: format!("device {days} d"),
            tone: GraphTone::Soon,
        };
    }
    if spoke.standing == "withheld" {
        return NodeCaption {
            text: "withheld".to_owned(),
            tone: GraphTone::Warn,
        };
    }
    NodeCaption {
        text: "device".to_owned(),
        tone: GraphTone::Dim,
    }
}

struct NodeInput {
    index: usize,
    kind: GraphNodeKind,
    name: Option<String>,
    id: Option<u64>,
    layer: usize,
    parent: Option<usize>,
    link: Option<GraphLink>,
    coordinator: bool,
    devices: usize,
    hub: bool,
    roles: Vec<String>,
    v4: Option<String>,
    v6: Option<String>,
    totals: Option<BytePair>,
    rate: Option<BytePair>,
    caption: NodeCaption,
    endpoint: Option<String>,
    path: Option<String>,
    path_detail: Option<String>,
    allowed_ips: Vec<String>,
    exit_enabled: bool,
    standing: Option<String>,
    days_left: Option<u64>,
    hub_label: Option<String>,
    permissions: PermissionSet,
}

#[expect(
    clippy::too_many_lines,
    reason = "single linear builder populating GraphNode metadata, inspection fields, summary strip, and actions"
)]
fn make_node(input: NodeInput) -> GraphNode {
    let label = match (&input.name, input.id) {
        (Some(name), _) if !name.is_empty() => name.clone(),
        (_, Some(id)) => format!("node {id}"),
        _ => "unknown".to_owned(),
    };
    let kind_str = match input.kind {
        GraphNodeKind::This => "this",
        GraphNodeKind::Member => "member",
        GraphNodeKind::Unseen => "unseen",
        GraphNodeKind::Device => "device",
    };
    let key = format!(
        "{kind_str}|{}|{}",
        input.id.map_or_else(String::new, |v| v.to_string()),
        input.name.as_deref().unwrap_or("")
    );
    let state = input
        .link
        .as_ref()
        .map(GraphLink::state)
        .unwrap_or(LinkState::None);
    let unseen_here = matches!(input.link, Some(GraphLink::Roster)) || input.kind == GraphNodeKind::Unseen;
    let live = input.link.is_some() && input.rate.is_some_and(|(rx, tx)| rx > 0 || tx > 0);

    let mut fields = Vec::new();
    let what = match input.kind {
        GraphNodeKind::This => "this computer: the hub serving this console",
        GraphNodeKind::Member => "member: a Linux server / computer running hopak",
        GraphNodeKind::Unseen => "member: a hub this computer has no direct peer for",
        GraphNodeKind::Device => "device: phone, tablet or laptop (PQC QUIC / WireGuard)",
    };
    fields.push(GraphField {
        label: "what".to_owned(),
        value: what.to_owned(),
        tone: GraphTone::Plain,
        mono: false,
    });
    if input.kind != GraphNodeKind::Device {
        let mut roles_list = input.roles.clone();
        if roles_list.is_empty() && input.kind == GraphNodeKind::Unseen {
            if input.coordinator {
                roles_list.push("coordinator".to_owned());
            }
            if input.devices > 0 {
                roles_list.push("gateway".to_owned());
            }
        }
        let mut words = roles_list.join(", ");
        if input.devices > 0 {
            if words.is_empty() {
                words = format!("{} device(s) connect through it", input.devices);
            } else {
                words = format!("{words}; {} device(s) connect through it", input.devices);
            }
        }
        let val = if words.is_empty() {
            "-".to_owned()
        } else if input.hub {
            format!("hub: {words}")
        } else {
            words
        };
        fields.push(GraphField {
            label: "roles".to_owned(),
            value: val,
            tone: GraphTone::Plain,
            mono: false,
        });
    }
    fields.push(GraphField {
        label: "node".to_owned(),
        value: input.id.map_or_else(|| "-".to_owned(), |id| format!("#{id}")),
        tone: GraphTone::Accent,
        mono: true,
    });
    fields.push(GraphField {
        label: "IPv4".to_owned(),
        value: input.v4.clone().unwrap_or_else(|| "-".to_owned()),
        tone: GraphTone::Accent,
        mono: true,
    });
    if let Some(v6) = &input.v6 {
        fields.push(GraphField {
            label: "IPv6".to_owned(),
            value: v6.clone(),
            tone: GraphTone::Accent,
            mono: true,
        });
    }
    if !input.allowed_ips.is_empty() && !unseen_here {
        fields.push(GraphField {
            label: "allowed IPs".to_owned(),
            value: input.allowed_ips.join(", "),
            tone: GraphTone::Plain,
            mono: true,
        });
    }
    if let Some(ep) = &input.endpoint {
        fields.push(GraphField {
            label: if input.kind == GraphNodeKind::This {
                "spoke endpoint".to_owned()
            } else {
                "endpoint".to_owned()
            },
            value: ep.clone(),
            tone: GraphTone::Plain,
            mono: true,
        });
    }
    if let Some(path) = &input.path {
        let val = match &input.path_detail {
            Some(detail) => format!("{path} ({detail})"),
            None => path.clone(),
        };
        fields.push(GraphField {
            label: "path".to_owned(),
            value: val,
            tone: if path == "direct" {
                GraphTone::Good
            } else {
                GraphTone::Warn
            },
            mono: true,
        });
    }
    if input.kind != GraphNodeKind::This {
        let (hs_val, hs_tone) = match &input.link {
            Some(GraphLink::Seen { age: Some(secs) }) => (
                format!("{} ago", format_duration(*secs)),
                if *secs <= FRESH_HANDSHAKE_SECS {
                    GraphTone::Good
                } else {
                    GraphTone::Warn
                },
            ),
            Some(GraphLink::Seen { age: None }) => ("never".to_owned(), GraphTone::Bad),
            Some(GraphLink::Roster) => ("from signed roster only".to_owned(), GraphTone::Dim),
            None => ("not a direct peer here".to_owned(), GraphTone::Dim),
        };
        fields.push(GraphField {
            label: "handshake".to_owned(),
            value: hs_val,
            tone: hs_tone,
            mono: false,
        });
    }
    if let Some((rx, tx)) = input.totals {
        fields.push(GraphField {
            label: "traffic".to_owned(),
            value: format!("↑ {} ↓ {}", format_bytes(tx), format_bytes(rx)),
            tone: GraphTone::Plain,
            mono: true,
        });
    }
    if let Some((rx, tx)) = input.rate {
        fields.push(GraphField {
            label: "rate".to_owned(),
            value: format!("↑ {}/s ↓ {}/s", format_bytes(tx), format_bytes(rx)),
            tone: if live { GraphTone::Good } else { GraphTone::Dim },
            mono: true,
        });
    }
    if input.kind == GraphNodeKind::Device {
        if let Some(hub_name) = &input.hub_label {
            fields.push(GraphField {
                label: "hub".to_owned(),
                value: hub_name.clone(),
                tone: GraphTone::Plain,
                mono: false,
            });
        }
        fields.push(GraphField {
            label: "internet exit".to_owned(),
            value: if input.exit_enabled {
                "enabled".to_owned()
            } else {
                "mesh only".to_owned()
            },
            tone: if input.exit_enabled {
                GraphTone::Good
            } else {
                GraphTone::Dim
            },
            mono: false,
        });
        if let Some(standing) = &input.standing {
            fields.push(GraphField {
                label: "standing".to_owned(),
                value: standing.clone(),
                tone: if standing == "active" {
                    GraphTone::Good
                } else {
                    GraphTone::Warn
                },
                mono: false,
            });
        }
        if let Some(days) = input.days_left {
            fields.push(GraphField {
                label: "expires in".to_owned(),
                value: format!("{days} day(s)"),
                tone: GraphTone::Plain,
                mono: false,
            });
        }
    }

    let mut summary = vec![SummarySegment {
        text: label.clone(),
        tone: GraphTone::Plain,
    }];
    if let Some(v4) = &input.v4 {
        summary.push(SummarySegment {
            text: v4.clone(),
            tone: GraphTone::Accent,
        });
    }
    if let Some((rx, tx)) = input.totals {
        summary.push(SummarySegment {
            text: format!("↑ {} ↓ {}", format_bytes(tx), format_bytes(rx)),
            tone: GraphTone::Plain,
        });
    }
    summary.push(SummarySegment {
        text: input.caption.text.clone(),
        tone: input.caption.tone,
    });

    let actions = contextual_actions(
        input.kind,
        input.name.as_deref(),
        input.exit_enabled,
        input.permissions,
    );

    GraphNode {
        index: input.index,
        kind: input.kind,
        key,
        label,
        name: input.name,
        id: input.id,
        layer: input.layer,
        parent: input.parent,
        children: Vec::new(),
        link: input.link,
        state,
        live,
        unseen_here,
        coordinator: input.coordinator,
        devices: input.devices,
        hub: input.hub,
        roles: input.roles,
        v4: input.v4,
        v6: input.v6,
        totals: input.totals,
        rate: input.rate,
        caption: input.caption,
        fields,
        summary,
        actions,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn builds_three_layer_topology_graph() {
        let doc = json!({
            "node": {
                "initialised": true,
                "name": "hub-home",
                "node_id": 1,
                "app4": "100.80.7.1",
                "roles": ["coordinator", "gateway"]
            },
            "roster": { "serial": 3 },
            "coordinator": { "connected": true, "node_id": 1 },
            "peers": [{
                "name": "hub-eu",
                "node_id": 2,
                "app4": "100.80.7.2",
                "roles": ["gateway"],
                "handshake_age_s": 25,
                "rx_bytes": 5000,
                "tx_bytes": 8000
            }],
            "spokes": [
                { "name": "my-iphone", "node_id": 3, "gateway": 1, "app4": "100.80.7.3", "handshake_age_s": 10, "exit": true },
                { "name": "eu-tablet", "node_id": 4, "gateway": 2, "app4": "100.80.7.4" }
            ]
        });
        let snap = AdminSnapshot::from_status_json(&doc);
        let graph = MeshGraph::build(&snap, None, PermissionSet::FULL);
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.nodes[0].kind, GraphNodeKind::This);
        assert_eq!(graph.nodes[0].layer, 0);
        assert_eq!(graph.nodes[1].kind, GraphNodeKind::Member);
        assert_eq!(graph.nodes[1].state, LinkState::Fresh);
        assert_eq!(graph.nodes[2].kind, GraphNodeKind::Device);
        assert_eq!(graph.nodes[2].layer, 1);
        assert_eq!(graph.nodes[3].kind, GraphNodeKind::Device);
        assert_eq!(graph.nodes[3].layer, 2);
        assert_eq!(graph.nodes[3].state, LinkState::Roster);
        assert_eq!(graph.nodes[3].parent, Some(1));
    }

    #[test]
    fn throughput_tracker_computes_deterministic_rates() {
        let s1 = AdminSnapshot::from_status_json(&json!({
            "node": { "initialised": true, "name": "hub", "node_id": 1 },
            "peers": [{ "name": "box2", "node_id": 2, "key": "PK1", "rx_bytes": 1000, "tx_bytes": 2000 }]
        }));
        let s2 = AdminSnapshot::from_status_json(&json!({
            "node": { "initialised": true, "name": "hub", "node_id": 1 },
            "peers": [{ "name": "box2", "node_id": 2, "key": "PK1", "rx_bytes": 3000, "tx_bytes": 6000 }]
        }));
        let mut tracker = ThroughputTracker::default();
        assert!(tracker.sample(&s1, 1000).is_none());
        let rates = tracker.sample(&s2, 3000).unwrap();
        assert_eq!(rates.get("key:PK1"), Some(&(1000, 2000)));
    }
}
