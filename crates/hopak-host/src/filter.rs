//! The text of table `inet hopak`: a pure function of the netmap and the ports of the implicit rules
//! (DESIGN.md section 8.3), or of a newcomer's bootstrap tunnel (section 3.4).
//!
//! The text follows the outline of section 8.3 line by line. Where the outline leaves a choice, the choice
//! is written beside the code that makes it and in DESIGN.md section 8.3. The same netmap and ports give
//! the same text byte for byte: every list is in the order of the netmap, which follows node ids and keys.
//! The bootstrap tunnel's table is written by the same functions where the two have a rule in common: the
//! non-destructive table setup, the chains' hooks and priority, loopback, the mesh-source drop, the
//! destination rule and the stateful rule.
//!
//! Reloads never delete table `inet hopak` (ISSUES #32): the preamble idempotently declares the table,
//! its dynamic `pinned` set, its static sets (`allowed_nested_src`, `relay_pairs`, and on an exit gateway
//! `exit_blocked_v4`) and its base chains, flushes the chains and static sets atomically inside one
//! `nft -f -` transaction, and repopulates them while leaving `@pinned` and its live elements untouched.
//!
//! Every node's `forward` chain drops spoofed mesh source addresses entering from non-hopak interfaces
//! first, before returning non-hopak traffic to ufw (ISSUES #83). On a relay, `@relay_pairs` carries both
//! the compiled relay pairs and, when the relay is not the coordinator host, the bidirectional transport
//! pairs between open invites and the coordinator host (ISSUES #12).
//!
//! A gateway whose netmap lists exit spokes ([`Netmap::exits`]) gets the lines of the internet exit
//! (DESIGN.md section 8.3, row 138; ISSUES #82): in `forward` the TCP MSS clamp, the exit accept against
//! `@exit_blocked_v4` (private/special ranges coalesced with host-connected public prefixes and the
//! gateway's resolved public endpoint) and the rejects; in `output` the ICMP errors to the exit spokes; and
//! a fourth chain, `postrouting`, of type `nat`, that masquerades them. When a gateway no longer has exit
//! spokes, the reload transaction flushes and deletes `postrouting` and `exit_blocked_v4` without touching
//! `@pinned`. None of the rules names the uplink: table `inet hopak-exit` is written elsewhere.

use std::fmt::{self, Display, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopak_core::{Access, DeviceId, EXIT_BLOCKED_V4, EXIT_BLOCKED_V6, IpNet, Netmap, PeerKind};
use hopak_policy::{ForwardDirection, ForwardRule, IngressRule, Party, PortRange, Ports};
use hopak_proto::{Ipv6Prefix, NodeId, Roles};

use crate::filter_defense::{self, DefensePlan};
use crate::nflog::{NFLOG_GROUP, NFLOG_SNAPLEN};
use crate::state::{BootstrapHost, DNS_PORT, DefenseFilterConfig, EdgeForwardConfig, FilterParams};

/// The family and name of the table (DESIGN.md section 8.3).
pub const TABLE: &str = "inet hopak";

/// The name of the dynamic pin set inside table `inet hopak` (DESIGN.md section 6.4).
pub const PINNED_SET: &str = "pinned";

/// The priority of the base chains: before the `filter` priority at which ufw's chains run, so that a drop
/// here is final before ufw sees the packet (DESIGN.md section 8.3).
const PRIORITY: &str = "filter - 10";

/// The priority of the exit's `nat` chain: the source NAT priority, where `nft` expects a masquerade
/// (DESIGN.md section 8.3, row 138).
const NAT_PRIORITY: &str = "srcnat";

/// The text that `nft -f -` reads to reload table `inet hopak` in one atomic transaction without deleting
/// the table or wiping `@pinned` (DESIGN.md section 8.3, ISSUES #32).
///
/// The preamble idempotently adds the table, dynamic `@pinned` set, static sets and base chains, flushes
/// the chains and static sets, tears down `postrouting` and `exit_blocked_v4` when no exit spokes exist,
/// and then repopulates the static sets and chains. `nft` applies the whole file atomically, so the host
/// is never without rules and live `@pinned` elements keep their remaining timeouts across reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FilterScript {
    text: String,
}

impl FilterScript {
    /// The whole text.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether this filter script contains pre-conntrack UDP port defense chains (`raw_prerouting`).
    #[inline]
    pub fn has_defense(&self) -> bool {
        self.text.contains("chain raw_prerouting {")
    }

    /// Whether this filter script contains `nfnetlink_log` group 88 telemetry rules.
    #[inline]
    pub fn has_nflog(&self) -> bool {
        let needle = format!("group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}");
        self.text.contains(&needle)
    }

    /// Returns a copy of this script with `log ... group 88 snaplen 64` lines removed, keeping all
    /// kernel enforcement and `NFT_MSG_GETOBJ` counters intact when `nfnetlink_log` is absent (§3.2).
    #[must_use]
    pub fn without_nflog(&self) -> Self {
        let needle = format!("group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}");
        if !self.text.contains(&needle) {
            return self.clone();
        }
        let mut text = String::with_capacity(self.text.len());
        for line in self.text.split_inclusive('\n') {
            if line.contains(&needle) {
                continue;
            }
            text.push_str(line);
        }
        Self { text }
    }

    /// Rewrites the elements of `@exit_blocked_v4` with `EXIT_BLOCKED_V4` coalesced with `extra`.
    ///
    /// Leaves non-exit scripts unchanged.
    pub(crate) fn with_exit_blocked(&self, extra: &[IpNet]) -> Self {
        let marker = "\tset exit_blocked_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = ";
        let Some(start) = self.text.find(marker) else {
            return self.clone();
        };
        let value_start = start + marker.len();
        let Some(rest) = self.text.get(value_start..) else {
            return self.clone();
        };
        let Some(rel_end) = rest.find('\n') else {
            return self.clone();
        };
        let blocked = format_ipv4_prefixes(&coalesce_ipv4_prefixes(extra));
        let mut text = String::with_capacity(self.text.len() + blocked.len());
        if let Some(before) = self.text.get(..value_start) {
            text.push_str(before);
        }
        text.push_str(&blocked);
        if let Some(after) = rest.get(rel_end..) {
            text.push_str(after);
        }
        Self { text }
    }
}

impl Display for FilterScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The filter of a netmap: table `inet hopak` with the dynamic `pinned` set, static sets
/// `allowed_nested_src`, `relay_pairs` (and `exit_blocked_v4` when exit spokes exist), and the chains
/// `input`, `forward` and `output` of DESIGN.md section 8.3, plus `postrouting` on a gateway with exit
/// spokes, and optional pre-conntrack UDP port defense rules (`designs/udp-port-defense-firewall.md` §3.2).
pub(crate) fn render(
    netmap: &Netmap,
    params: FilterParams,
    defense: Option<&DefenseFilterConfig>,
    extra_exit_blocked: &[IpNet],
    edge: Option<&EdgeForwardConfig>,
) -> FilterScript {
    let facts = Facts::of(netmap);
    let mesh4 = netmap.address_plan().mesh4();
    let defense_plan = defense.and_then(|cfg| {
        DefensePlan::build(
            params,
            facts.gateway,
            (mesh4.network(), mesh4.prefix_len()),
            facts.ula,
            cfg,
        )
    });
    let has_postrouting = facts.has_exits();
    let has_exit_blocked = facts.has_exits() || edge.is_some();
    let mut out = Out::default();
    netmap_preamble(
        &mut out,
        format_args!(
            "Table {TABLE} of node {}, generated by hopak (DESIGN.md section 8.3{}).",
            netmap.me(),
            if defense_plan.is_some() {
                " + UDP defense"
            } else {
                ""
            }
        ),
        has_postrouting,
        has_exit_blocked,
        defense_plan.as_ref(),
    );
    out.line(0, format_args!("table {TABLE} {{"));
    pinned(&mut out);
    if let Some(plan) = &defense_plan {
        filter_defense::table_body(&mut out, plan);
    }
    out.blank();
    allowed_nested_src(&mut out, &facts);
    out.blank();
    relay_pairs_set(&mut out, &facts);
    if has_exit_blocked {
        out.blank();
        exit_blocked_set(&mut out, extra_exit_blocked);
    }
    out.blank();
    input(&mut out, &facts, netmap, params);
    out.blank();
    forward(&mut out, &facts, netmap, edge);
    out.blank();
    output(&mut out, &facts, netmap, params);
    if has_postrouting {
        out.blank();
        postrouting(&mut out, &facts);
    }
    out.line(0, "}");
    FilterScript { text: out.text }
}

/// The filter of a newcomer's bootstrap tunnel (DESIGN.md sections 3.4 and 8.3): on `hpk0`, the agent's
/// control stream to the coordinator host and its replies, and nothing else. [`BootstrapHost`] gives the
/// rules and the reasons.
///
/// It declares no `pinned` set: nothing nests through a tunnel with one peer, and the netmap's table
/// idempotently adds `pinned` when it replaces the chains.
pub(crate) fn render_bootstrap(tunnel: &BootstrapHost) -> FilterScript {
    let mesh = DeviceId::Mesh.interface();
    let ours = quoted_set(&[mesh]);
    let mut out = Out::default();
    bootstrap_preamble(
        &mut out,
        format_args!(
            "Table {TABLE} of the bootstrap tunnel of node {}, generated by hopak (DESIGN.md sections 3.4 \
             and 8.3).",
            tunnel.me()
        ),
    );
    out.line(0, format_args!("table {TABLE} {{"));
    // In: replies to the node's own address, and nothing else. No roster gives it an IPv4 address yet.
    chain_start(&mut out, "input");
    // No roster, no names: the bootstrap tunnel has no responder.
    input_start(&mut out, &ours, None, tunnel.ula().prefix(), (None, None));
    own_addresses(&mut out, None, &[tunnel.address()]);
    stateful(&mut out, 2, "");
    out.line(2, "drop");
    out.line(1, "}");
    out.blank();
    // Nothing is forwarded into or out of the tunnel, nor through a `hpk-gw0` that an earlier membership left
    // (ISSUES #55), and spoofed ULA mesh sources from non-hopak interfaces are dropped first (ISSUES #83).
    forward_start(
        &mut out,
        &quoted_set(&[mesh, DeviceId::Gateway.interface()]),
        None,
        tunnel.ula().prefix(),
    );
    out.line(2, "drop");
    out.line(1, "}");
    out.blank();
    // Out: the agent's control stream. As in the netmap's table, an unprivileged socket is kept from the
    // control port and a packet without a socket passes: a reset or an acknowledgement the kernel sends for
    // a stream that only the agent's sockets can have opened, since every other packet to the port is
    // dropped. Keeping those back would leave the coordinator's half of each closed attempt open until it
    // times out.
    chain_start(&mut out, "output");
    let stream = format!(
        "oifname \"{mesh}\" ip6 daddr {} tcp dport {}",
        tunnel.coordinator(),
        tunnel.control_port()
    );
    out.line(2, format_args!("{stream} meta skuid != 0 drop"));
    out.line(2, format_args!("{stream} accept"));
    out.line(2, format_args!("oifname \"{mesh}\" drop"));
    out.line(1, "}");
    out.line(0, "}");
    FilterScript { text: out.text }
}

/// Non-destructive preamble for a netmap reload (ISSUES #32): ensures table `inet hopak`, dynamic
/// `@pinned`, static sets, and base chains exist, flushes the chains and static sets atomically, and
/// removes `postrouting` and `exit_blocked_v4` when no exit spokes are active. Never deletes the table or
/// flushes `@pinned`.
fn netmap_preamble(
    out: &mut Out,
    comment: impl Display,
    has_postrouting: bool,
    has_exit_blocked: bool,
    defense: Option<&DefensePlan>,
) {
    out.line(0, format_args!("# {comment}"));
    out.line(0, format_args!("add table {TABLE}"));
    out.line(
        0,
        format_args!("add set {TABLE} {PINNED_SET} {{ type ipv6_addr; flags timeout; }}"),
    );
    out.line(
        0,
        format_args!("add set {TABLE} allowed_nested_src {{ type ipv6_addr; flags interval; }}"),
    );
    out.line(
        0,
        format_args!("add set {TABLE} relay_pairs {{ type ipv6_addr . ipv6_addr; }}"),
    );
    if let Some(plan) = defense {
        filter_defense::preamble_declarations(out, plan);
    }
    for hook in ["input", "forward", "output"] {
        out.line(
            0,
            format_args!(
                "add chain {TABLE} {hook} {{ type filter hook {hook} priority {PRIORITY}; policy accept; }}"
            ),
        );
    }
    if has_exit_blocked {
        out.line(
            0,
            format_args!("add set {TABLE} exit_blocked_v4 {{ type ipv4_addr; flags interval; }}"),
        );
    }
    if has_postrouting {
        out.line(
            0,
            format_args!(
                "add chain {TABLE} postrouting {{ type nat hook postrouting priority {NAT_PRIORITY}; \
                 policy accept; }}"
            ),
        );
    }
    if let Some(plan) = defense {
        filter_defense::preamble_flushes(out, plan);
    }
    for hook in ["input", "forward", "output"] {
        out.line(0, format_args!("flush chain {TABLE} {hook}"));
    }
    out.line(0, format_args!("flush set {TABLE} allowed_nested_src"));
    out.line(0, format_args!("flush set {TABLE} relay_pairs"));
    if has_postrouting {
        out.line(0, format_args!("flush chain {TABLE} postrouting"));
    } else {
        // Ensure any `postrouting` chain left by an earlier exit grant is torn down cleanly without failing
        // when absent and without loading `nf_nat` on non-exit hosts.
        out.line(0, format_args!("add chain {TABLE} postrouting"));
        out.line(0, format_args!("flush chain {TABLE} postrouting"));
        out.line(0, format_args!("delete chain {TABLE} postrouting"));
    }
    if has_exit_blocked {
        out.line(0, format_args!("flush set {TABLE} exit_blocked_v4"));
    } else {
        out.line(
            0,
            format_args!("add set {TABLE} exit_blocked_v4 {{ type ipv4_addr; flags interval; }}"),
        );
        out.line(0, format_args!("delete set {TABLE} exit_blocked_v4"));
    }
}

/// Non-destructive preamble for the bootstrap tunnel (DESIGN.md sections 3.4 and 8.3, ISSUES #32): ensures
/// the table and filter base chains exist, flushes them, and removes any leftover `postrouting` chain.
fn bootstrap_preamble(out: &mut Out, comment: impl Display) {
    out.line(0, format_args!("# {comment}"));
    out.line(0, format_args!("add table {TABLE}"));
    for hook in ["input", "forward", "output"] {
        out.line(
            0,
            format_args!(
                "add chain {TABLE} {hook} {{ type filter hook {hook} priority {PRIORITY}; policy accept; }}"
            ),
        );
    }
    for hook in ["input", "forward", "output"] {
        out.line(0, format_args!("flush chain {TABLE} {hook}"));
    }
    out.line(0, format_args!("add chain {TABLE} postrouting"));
    out.line(0, format_args!("flush chain {TABLE} postrouting"));
    out.line(0, format_args!("delete chain {TABLE} postrouting"));
}

/// The first lines of a base chain named after its hook, at [`PRIORITY`] and with policy accept: what the
/// table does not drop goes on to ufw.
fn chain_start(out: &mut Out, hook: &str) {
    out.line(1, format_args!("chain {hook} {{"));
    out.line(
        2,
        format_args!("type filter hook {hook} priority {PRIORITY}; policy accept;"),
    );
}

/// The first rules of the input chain: loopback, then the DNS responder's port on `responder`, the node's
/// app addresses, dropped from every other interface, then mesh sources dropped on every interface but
/// `ours`, where `mesh4` is the IPv4 prefix if the node knows it, then whatever else arrives elsewhere left
/// to ufw.
fn input_start(
    out: &mut Out,
    ours: &str,
    mesh4: Option<&str>,
    ula: Ipv6Prefix,
    responder: (Option<Ipv4Addr>, Option<Ipv6Addr>),
) {
    // Loopback first: the node's own traffic to its mesh addresses, the resolver's queries included.
    out.line(2, "iif \"lo\" accept");
    // The responder answers the local resolver alone (DESIGN.md sections 7.4 and 8.3, decision-log row 147).
    // Its port is dropped on hpk0 and hpk-gw0 further down; these lines also drop it on every other
    // interface, where the `return` below would leave a LAN host that routes to an app address to ufw.
    let (v4, v6) = responder;
    if let Some(own) = v4 {
        out.line(
            2,
            format_args!("ip daddr {own} meta l4proto {{ tcp, udp }} th dport {DNS_PORT} drop"),
        );
    }
    if let Some(own) = v6 {
        out.line(
            2,
            format_args!("ip6 daddr {own} meta l4proto {{ tcp, udp }} th dport {DNS_PORT} drop"),
        );
    }
    if let Some(mesh4) = mesh4 {
        out.line(2, format_args!("iifname != {ours} ip saddr {mesh4} drop"));
    }
    out.line(2, format_args!("iifname != {ours} ip6 saddr {ula} drop"));
    // Whatever else arrives on other interfaces is not this table's business: ufw judges it.
    out.line(2, format_args!("iifname != {ours} return"));
}

/// The first lines of the forward chain: mesh sources arriving on any interface other than `ours` are
/// dropped unconditionally before non-hopak traffic returns to ufw (DESIGN.md section 8.3, ISSUES #83).
///
/// On a host whose uplink forwards (`net.ipv4.ip_forward = 1`, Docker, or an exit grant) and whose
/// reverse-path filter is loose, a LAN host could otherwise spoof a mesh source address matching the reply
/// direction of a live flow and inject it into `hpk0` or `hpk-gw0` through the stateful accept.
fn forward_start(out: &mut Out, ours: &str, mesh4: Option<&str>, ula: Ipv6Prefix) {
    chain_start(out, "forward");
    if let Some(mesh4) = mesh4 {
        out.line(2, format_args!("iifname != {ours} ip saddr {mesh4} drop"));
    }
    out.line(2, format_args!("iifname != {ours} ip6 saddr {ula} drop"));
    out.line(2, format_args!("iifname != {ours} oifname != {ours} return"));
}

/// What the chains are made of, read once from the netmap.
struct Facts {
    me: NodeId,
    /// The interfaces of this node's devices, the mesh device first: what the input chain takes for its
    /// own. The forward chain names both devices on every node.
    ifaces: Vec<&'static str>,
    /// Whether this node has the spoke device.
    gateway: bool,
    /// Whether this node is the coordinator host.
    coordinator: bool,
    mesh4: String,
    ula: Ipv6Prefix,
    own_v4: Option<Ipv4Addr>,
    own_v6: Option<Ipv6Addr>,
    /// This node's transport addresses, one in the prefix of each relay it holds as a peer.
    transports: Vec<Ipv6Addr>,
    /// The transport prefixes of the relays this node holds as peers with full access.
    relay_prefixes: Vec<Ipv6Prefix>,
    /// Bidirectional `(src, dst)` transport pairs forwarded on `hpk0` when this node is a relay: both the
    /// compiled policy pairs and, on a non-coordinator relay, open-invite <-> coordinator-host pairs
    /// (DESIGN.md section 3.3, section 8.3, ISSUES #12).
    relay_pairs: Vec<(Ipv6Addr, Ipv6Addr)>,
    /// The app IPv6 addresses of the members on the mesh device with full access.
    full_members: Vec<Ipv6Addr>,
    /// The app IPv6 addresses of every member on the mesh device, restricted ones too.
    members: Vec<Ipv6Addr>,
    /// The app IPv6 addresses of the open invites on the mesh device.
    invites: Vec<Ipv6Addr>,
    /// The app addresses of the visible nodes, which may send echo requests.
    visible_v4: Vec<Ipv4Addr>,
    visible_v6: Vec<Ipv6Addr>,
    /// The app addresses of this gateway's exit spokes, in rising order; empty on every other node.
    exit_v4: Vec<Ipv4Addr>,
    exit_v6: Vec<Ipv6Addr>,
    /// The app addresses of mesh members authorized to use this `Roles::EXIT` node (DESIGN.md §5.10).
    member_exit_v4: Vec<Ipv4Addr>,
    member_exit_v6: Vec<Ipv6Addr>,
}

impl Facts {
    fn of(netmap: &Netmap) -> Self {
        let plan = netmap.address_plan();
        let ula = plan.ula();
        let app6 = ula.app_prefix();
        let mesh = netmap.mesh();
        let gateway = netmap.gateway().is_some();
        let coordinator = netmap.roles().contains(Roles::COORDINATOR);
        let mut ifaces = vec![DeviceId::Mesh.interface()];
        if gateway {
            ifaces.push(DeviceId::Gateway.interface());
        }
        let own_v4 = mesh.addresses().iter().find_map(|net| match net.addr() {
            IpAddr::V4(addr) => Some(addr),
            IpAddr::V6(_) => None,
        });
        let own6 = mesh.addresses().iter().filter_map(|net| match net.addr() {
            IpAddr::V6(addr) => Some(addr),
            IpAddr::V4(_) => None,
        });
        let (app_own, transports): (Vec<Ipv6Addr>, Vec<Ipv6Addr>) =
            own6.partition(|addr| app6.contains(*addr));
        let app_v6 = |node: NodeId| plan.app(node).ok().map(|(_, v6)| v6);
        let mut full_members = Vec::new();
        let mut members = Vec::new();
        let mut invites = Vec::new();
        let mut invite_nodes = Vec::new();
        let mut coord_peer: Option<NodeId> = None;
        for peer in mesh.peers() {
            match peer.kind() {
                PeerKind::Member(member) => {
                    members.extend(app_v6(peer.node()));
                    if member.access() == Access::Full {
                        full_members.extend(app_v6(peer.node()));
                    }
                    if member.roles().contains(Roles::COORDINATOR) {
                        coord_peer = Some(peer.node());
                    }
                }
                PeerKind::Invite => {
                    invites.extend(app_v6(peer.node()));
                    invite_nodes.push(peer.node());
                }
                PeerKind::Spoke(_) => {}
            }
        }
        // A relay that is restricted to the control and sync ports carries no nested WireGuard for this node.
        let relay_prefixes = netmap
            .relays()
            .iter()
            .filter(|relay| {
                mesh.peer(&relay.key()).is_some_and(
                    |peer| matches!(peer.kind(), PeerKind::Member(member) if member.access() == Access::Full),
                )
            })
            .map(hopak_core::Relay::prefix)
            .collect::<Vec<_>>();
        let relay_pairs = collect_relay_pairs(netmap, coord_peer, &invite_nodes);
        let visible: Vec<(Ipv4Addr, Ipv6Addr)> = netmap
            .policy()
            .compiled()
            .visible()
            .iter()
            .filter_map(|node| plan.app(*node).ok())
            .collect();
        // The netmap lists exit spokes on a gateway alone. Reading them only there keeps the forward chain in
        // step with the output chain, which writes the lines of the spoke device on a gateway alone.
        let exits = if gateway { netmap.exits() } else { &[] };
        Self {
            me: netmap.me(),
            ifaces,
            gateway,
            coordinator,
            mesh4: plan.mesh4().to_string(),
            ula: ula.prefix(),
            own_v4,
            own_v6: app_own.first().copied(),
            transports: sorted(transports),
            relay_prefixes: sorted_prefixes(relay_prefixes),
            relay_pairs: sorted(relay_pairs),
            full_members: sorted(full_members),
            members: sorted(members),
            invites: sorted(invites),
            visible_v4: visible.iter().map(|(v4, _)| *v4).collect(),
            visible_v6: visible.iter().map(|(_, v6)| *v6).collect(),
            exit_v4: sorted(exits.iter().map(hopak_core::ExitSpoke::v4).collect()),
            exit_v6: sorted(exits.iter().map(hopak_core::ExitSpoke::v6).collect()),
            member_exit_v4: sorted(
                netmap
                    .member_exits()
                    .iter()
                    .map(hopak_core::ExitMember::v4)
                    .collect(),
            ),
            member_exit_v6: sorted(
                netmap
                    .member_exits()
                    .iter()
                    .map(hopak_core::ExitMember::v6)
                    .collect(),
            ),
        }
    }

    /// Whether this node forwards internet exit traffic for spokes or authorized exit members
    /// (DESIGN.md section 8.3, row 138; section 5.10, row 166).
    fn has_exits(&self) -> bool {
        !self.exit_v4.is_empty() || !self.member_exit_v4.is_empty()
    }

    fn has_spoke_exits(&self) -> bool {
        !self.exit_v4.is_empty()
    }

    fn has_member_exits(&self) -> bool {
        !self.member_exit_v4.is_empty()
    }

    /// The interface a source arrives on at this node: a spoke of this gateway on the spoke device, every
    /// other source, other gateways' spokes included, on the mesh device.
    fn iface_of(&self, party: Party) -> &'static str {
        if self.gateway && party.gateway() == Some(self.me) {
            DeviceId::Gateway.interface()
        } else {
            DeviceId::Mesh.interface()
        }
    }
}

fn sorted_prefixes(mut prefixes: Vec<Ipv6Prefix>) -> Vec<Ipv6Prefix> {
    prefixes.sort_unstable_by_key(|prefix| (prefix.network(), prefix.prefix_len()));
    prefixes.dedup();
    prefixes
}

/// Collects bidirectional `(src, dst)` relay transport pairs for `@relay_pairs` (DESIGN.md section 8.3,
/// ISSUES #12): both compiled policy pairs and, on a non-coordinator relay, open-invite <-> coordinator
/// transport pairs.
fn collect_relay_pairs(
    netmap: &Netmap,
    coord_peer: Option<NodeId>,
    invite_nodes: &[NodeId],
) -> Vec<(Ipv6Addr, Ipv6Addr)> {
    let mut pairs: Vec<(Ipv6Addr, Ipv6Addr)> = netmap
        .policy()
        .compiled()
        .relay_pairs()
        .iter()
        .flat_map(|pair| {
            let (a, b) = pair.transports();
            [(a, b), (b, a)]
        })
        .collect();
    let roles = netmap.roles();
    if roles.contains(Roles::RELAY)
        && !roles.contains(Roles::COORDINATOR)
        && let Some(coord_node) = coord_peer
        && let Ok(coord_transport) = netmap.address_plan().ula().transport(netmap.me(), coord_node)
    {
        let ula = netmap.address_plan().ula();
        for &invite_node in invite_nodes {
            if let Ok(invite_transport) = ula.transport(netmap.me(), invite_node) {
                pairs.push((invite_transport, coord_transport));
                pairs.push((coord_transport, invite_transport));
            }
        }
    }
    pairs
}

/// The items in rising order, each once: the order in which `nft list` prints the elements of a set.
fn sorted<T: Ord>(mut items: Vec<T>) -> Vec<T> {
    items.sort_unstable();
    items.dedup();
    items
}

/// The dynamic set of DESIGN.md section 6.4. Its elements, the transport addresses of pinned peers, are
/// written over `nf_tables` netlink with a timeout and survive every non-destructive reload (ISSUES #32).
fn pinned(out: &mut Out) {
    out.line(1, format_args!("set {PINNED_SET} {{"));
    out.line(2, "type ipv6_addr");
    out.line(2, "flags timeout");
    out.line(1, "}");
}

/// Static interval set of relay transport prefixes allowed to deliver nested tunnel datagrams into `hpk0`,
/// flushed and repopulated on every reload (ISSUES #32).
fn allowed_nested_src(out: &mut Out, facts: &Facts) {
    out.line(1, "set allowed_nested_src {");
    out.line(2, "type ipv6_addr");
    out.line(2, "flags interval");
    if !facts.relay_prefixes.is_empty() {
        out.line(2, format_args!("elements = {}", braced(&facts.relay_prefixes)));
    }
    out.line(1, "}");
}

/// Static set of bidirectional transport address pairs forwarded on `hpk0` by a relay (DESIGN.md section
/// 8.3, ISSUES #12, #32), flushed and repopulated on every reload.
fn relay_pairs_set(out: &mut Out, facts: &Facts) {
    out.line(1, "set relay_pairs {");
    out.line(2, "type ipv6_addr . ipv6_addr");
    if !facts.relay_pairs.is_empty() {
        let pairs: Vec<String> = facts
            .relay_pairs
            .iter()
            .map(|(a, b)| format!("{a} . {b}"))
            .collect();
        out.line(2, format_args!("elements = {}", braced(&pairs)));
    }
    out.line(1, "}");
}

/// Static interval set of IPv4 prefixes an exit spoke may not reach through this gateway (DESIGN.md
/// section 8.3, ISSUES #82): `EXIT_BLOCKED_V4` coalesced with host-connected public prefixes and any
/// resolved gateway public endpoint addresses.
fn exit_blocked_set(out: &mut Out, extra: &[IpNet]) {
    let blocked = coalesce_ipv4_prefixes(extra);
    out.line(1, "set exit_blocked_v4 {");
    out.line(2, "type ipv4_addr");
    out.line(2, "flags interval");
    out.line(2, format_args!("elements = {}", format_ipv4_prefixes(&blocked)));
    out.line(1, "}");
}

fn tunnel_dport_expr(params: FilterParams) -> String {
    let wg_port = params.wg_port();
    match params.quic_port() {
        Some(quic_port) if wg_port == 0 => quic_port.to_string(),
        Some(quic_port) if quic_port != wg_port => {
            let ports = sorted(vec![wg_port, quic_port]);
            set(&ports)
        }
        _ => wg_port.to_string(),
    }
}

fn input(out: &mut Out, facts: &Facts, netmap: &Netmap, params: FilterParams) {
    let mesh = DeviceId::Mesh.interface();
    let ours = quoted_set(&facts.ifaces);
    let tunnel_dports = tunnel_dport_expr(params);
    chain_start(out, "input");
    input_start(
        out,
        &ours,
        Some(&facts.mesh4),
        facts.ula,
        (facts.own_v4, facts.own_v6),
    );
    // The pin precedes the stateful shortcut, which would pass a pinned peer's nested datagrams as replies.
    out.line(
        2,
        format_args!("iifname \"{mesh}\" ip6 saddr @pinned udp dport {tunnel_dports} drop"),
    );
    destination(out, facts, &tunnel_dports);
    stateful(out, 2, "");
    if !facts.relay_prefixes.is_empty() {
        out.line(
            2,
            format_args!("iifname \"{mesh}\" ip6 saddr @allowed_nested_src udp dport {tunnel_dports} accept"),
        );
    }
    // The agents' channel speaks between app IPv6 addresses (DESIGN.md sections 7.1 and 13.4). A member
    // restricted to the control and sync ports keeps those two.
    let in_band = params.in_band_port();
    if !facts.full_members.is_empty() {
        let sources = set(&facts.full_members);
        out.line(
            2,
            format_args!(
                "iifname \"{mesh}\" ip6 saddr {sources} udp sport {in_band} udp dport {in_band} accept"
            ),
        );
    }
    if !facts.members.is_empty() {
        let sources = set(&facts.members);
        let sync = params.sync_port();
        out.line(
            2,
            format_args!("iifname \"{mesh}\" ip6 saddr {sources} tcp dport {sync} accept"),
        );
    }
    if facts.coordinator {
        let sources = sorted([facts.members.as_slice(), facts.invites.as_slice()].concat());
        if !sources.is_empty() {
            let control = params.control_port();
            let sources = set(&sources);
            out.line(
                2,
                format_args!("iifname \"{mesh}\" ip6 saddr {sources} tcp dport {control} accept"),
            );
        }
    }
    let reserved = sorted(vec![DNS_PORT, params.control_port(), in_band, params.sync_port()]);
    out.line(
        2,
        format_args!("meta l4proto {{ tcp, udp }} th dport {} drop", set(&reserved)),
    );
    echo_requests(out, facts);
    for rule in netmap.policy().compiled().ingress() {
        ingress(out, facts, rule);
    }
    out.line(2, "drop");
    out.line(1, "}");
}

/// The destination rule: a member reaches this node's app addresses, and its transport addresses with
/// nested tunnel packets on the mesh device alone, so nothing bound to a LAN or bridge address is reachable
/// through the mesh.
fn destination(out: &mut Out, facts: &Facts, tunnel_dports: &str) {
    let mesh = DeviceId::Mesh.interface();
    let own6: Vec<Ipv6Addr> = facts
        .own_v6
        .into_iter()
        .chain(facts.transports.iter().copied())
        .collect();
    own_addresses(out, facts.own_v4, &own6);
    if !facts.transports.is_empty() {
        let transports = set(&facts.transports);
        out.line(
            2,
            format_args!("ip6 daddr {transports} iifname != \"{mesh}\" drop"),
        );
        out.line(2, format_args!("ip6 daddr {transports} meta l4proto != udp drop"));
        out.line(
            2,
            format_args!("ip6 daddr {transports} udp dport != {tunnel_dports} drop"),
        );
    }
}

/// Drops what is addressed to none of the node's own addresses, `own_v4` and `own_v6`: a family without one
/// is dropped whole.
fn own_addresses(out: &mut Out, own_v4: Option<Ipv4Addr>, own_v6: &[Ipv6Addr]) {
    match own_v4 {
        Some(own) => out.line(2, format_args!("ip daddr != {own} drop")),
        None => out.line(2, "meta nfproto ipv4 drop"),
    }
    if own_v6.is_empty() {
        out.line(2, "meta nfproto ipv6 drop");
    } else {
        out.line(2, format_args!("ip6 daddr != {} drop", set(own_v6)));
    }
}

/// The stateful shortcut, in the reply direction only (DESIGN.md section 8.1 and decision-log row 25).
fn stateful(out: &mut Out, depth: usize, prefix: &str) {
    out.line(depth, format_args!("{prefix}ct state related accept"));
    out.line(
        depth,
        format_args!("{prefix}ct state established ct direction reply accept"),
    );
}

/// Echo requests from the nodes that are visible to this one (DESIGN.md section 8.1): the message types of
/// `hopak-policy`, so the Linux table and the engine agree.
fn echo_requests(out: &mut Out, facts: &Facts) {
    let mesh = DeviceId::Mesh.interface();
    let all = Ports::all();
    let messages = all.icmp_messages();
    if !facts.visible_v4.is_empty() {
        let types: Vec<u8> = messages.iter().map(|message| message.v4_type()).collect();
        let sources = set(&facts.visible_v4);
        out.line(
            2,
            format_args!(
                "iifname \"{mesh}\" ip saddr {sources} icmp type {} accept",
                set(&types)
            ),
        );
    }
    if !facts.visible_v6.is_empty() {
        let types: Vec<u8> = messages.iter().map(|message| message.v6_type()).collect();
        let sources = set(&facts.visible_v6);
        out.line(
            2,
            format_args!(
                "iifname \"{mesh}\" ip6 saddr {sources} icmpv6 type {} accept",
                set(&types)
            ),
        );
    }
}

/// One compiled ingress rule: what one source may reach on this node.
fn ingress(out: &mut Out, facts: &Facts, rule: &IngressRule) {
    let src = rule.src();
    let iface = facts.iface_of(src);
    let v4 = format!("iifname \"{iface}\" ip saddr {}", src.v4());
    let v6 = format!("iifname \"{iface}\" ip6 saddr {}", src.v6());
    ports(out, 2, &v4, &v6, rule.ports());
}

/// The accept rules for a port set, once for each address family: `head4` and `head6` are what comes
/// before the protocol match.
fn ports(out: &mut Out, depth: usize, head4: &str, head6: &str, ports: &Ports) {
    let messages = ports.icmp_messages();
    for (head, family) in [(head4, Family::V4), (head6, Family::V6)] {
        if !messages.is_empty() {
            let types: Vec<u8> = messages
                .iter()
                .map(|message| match family {
                    Family::V4 => message.v4_type(),
                    Family::V6 => message.v6_type(),
                })
                .collect();
            let icmp = match family {
                Family::V4 => "icmp",
                Family::V6 => "icmpv6",
            };
            out.line(depth, format_args!("{head} {icmp} type {} accept", set(&types)));
        }
        for (proto, ranges) in [("tcp", ports.tcp()), ("udp", ports.udp())] {
            if !ranges.is_empty() {
                out.line(
                    depth,
                    format_args!("{head} {proto} dport {} accept", range_set(ranges)),
                );
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

fn forward(out: &mut Out, facts: &Facts, netmap: &Netmap, edge: Option<&EdgeForwardConfig>) {
    let mesh = DeviceId::Mesh.interface();
    let spokes = DeviceId::Gateway.interface();
    // Both devices on every node, unlike the input chain: a node that lost the gateway role keeps `hpk-gw0`
    // with its spokes and may keep its forwarding flags, as after a restart (ISSUES #55), and what it would
    // forward from them must meet the final drop, not ufw (DESIGN.md section 8.3, decision-log row 118).
    let ours = quoted_set(&[mesh, spokes]);
    forward_start(out, &ours, Some(facts.mesh4.as_str()), facts.ula);
    // The relay forward rule (DESIGN.md section 8.3, point 4; ISSUES #12). Nested WireGuard between the
    // transport addresses of a pair in `@relay_pairs`, in both directions; the port is the receiver's own
    // business, whose input chain admits its tunnel port alone on a transport address.
    if !facts.relay_pairs.is_empty() {
        out.line(
            2,
            format_args!(
                "iifname \"{mesh}\" oifname \"{mesh}\" \
                 ip6 saddr . ip6 daddr @relay_pairs meta l4proto udp accept"
            ),
        );
    }
    out.line(2, format_args!("iifname \"{mesh}\" oifname \"{mesh}\" drop"));
    if facts.has_exits() {
        exit_clamp(out, facts, &ours);
    }
    stateful(out, 2, "");
    if facts.gateway {
        for rule in netmap.policy().compiled().forward() {
            let (inbound, outbound) = match rule.direction() {
                ForwardDirection::SpokeToMesh => (spokes, mesh),
                ForwardDirection::MeshToSpoke => (mesh, spokes),
                ForwardDirection::SpokeToSpoke => (spokes, spokes),
                // Not forwarded: the output chain filters what the gateway itself sends to a spoke.
                ForwardDirection::GatewayToSpoke => continue,
            };
            forwarded(out, inbound, outbound, rule);
        }
    }
    if facts.has_exits() {
        exit_forward(out, facts, &ours);
    }
    if let Some(edge) = edge {
        edge_lan_forward(out, facts, edge);
    }
    out.line(2, "drop");
    out.line(1, "}");
}

/// Permits authorized Home Edge Shield LAN traffic routed into `hpk0` through `table inet hopak`
/// (`HOST-02`).
///
/// In Linux `nf_tables`, an `accept` in `table inet hopak-edge` terminates only that table; the
/// packet still traverses `table inet hopak`'s `forward` chain. Return traffic (`hpk0 -> lan_if`) is
/// already accepted by the stateful `ct state established, related` rule above, while spoofed mesh
/// source addresses from `lan_if` are already dropped by `forward_start`.
fn edge_lan_forward(out: &mut Out, facts: &Facts, edge: &EdgeForwardConfig) {
    let lan = edge.lan_if.as_str();
    let mesh = DeviceId::Mesh.interface();
    let head = format!("iifname \"{lan}\" oifname \"{mesh}\"");
    out.line(2, format_args!("{head} ct state {{ invalid, untracked }} drop"));
    if edge.allow_lan_to_mesh {
        out.line(2, format_args!("{head} ip daddr {} accept", facts.mesh4));
        out.line(2, format_args!("{head} ip6 daddr {} accept", facts.ula));
    }
    out.line(2, format_args!("{head} ip daddr != @exit_blocked_v4 accept"));
    if edge.tunnel_ipv6 {
        let blocked_v6: Vec<String> = EXIT_BLOCKED_V6
            .iter()
            .map(|(net, len)| format!("{net}/{len}"))
            .collect();
        out.line(
            2,
            format_args!("{head} ip6 daddr != {} accept", braced(&blocked_v6)),
        );
    }
}

/// What every exit line of `forward` and `postrouting` starts with: from the spoke device to an interface
/// that is not ours, which is where the uplink is, without naming it.
fn exit_head(ours: &str) -> String {
    format!("iifname \"{}\" oifname != {ours}", DeviceId::Gateway.interface())
}

/// The TCP MSS clamp for the exit spokes, in both directions (DESIGN.md section 8.3, row 138).
///
/// It stands before the stateful rule, which takes a SYN-ACK as an established reply. `rt mtu` takes the
/// smaller MTU of the route out and of the route back to the source, less 40, so a far side behind an MTU of
/// 1500 learns the segment size of the mesh: 1240 with `hpk-gw0` at 1280, as the spike of 2026-12-01 showed.
fn exit_clamp(out: &mut Out, facts: &Facts, ours: &str) {
    let clamp = "tcp flags syn tcp option maxseg size set rt mtu";
    if facts.has_spoke_exits() {
        let exits = set(&facts.exit_v4);
        out.line(2, format_args!("{} ip saddr {exits} {clamp}", exit_head(ours)));
        out.line(
            2,
            format_args!(
                "iifname != {ours} oifname \"{}\" ip daddr {exits} {clamp}",
                DeviceId::Gateway.interface()
            ),
        );
    }
    if facts.has_member_exits() {
        let mesh = DeviceId::Mesh.interface();
        let exits = set(&facts.member_exit_v4);
        out.line(
            2,
            format_args!("iifname \"{mesh}\" oifname != {ours} ip saddr {exits} {clamp}"),
        );
        out.line(
            2,
            format_args!("iifname != {ours} oifname \"{mesh}\" ip daddr {exits} {clamp}"),
        );
    }
}

/// The exit itself, after the compiled spoke rules (DESIGN.md section 8.3, row 138; §5.10, row 166): IPv4
/// of an exit spoke or authorized exit member that leaves through an interface not ours is accepted unless
/// its destination is in the blocked list, and refused at once otherwise; IPv6 is refused when not tunneled.
fn exit_forward(out: &mut Out, facts: &Facts, ours: &str) {
    if facts.has_spoke_exits() {
        let head = exit_head(ours);
        let v4 = format!("{head} ip saddr {}", set(&facts.exit_v4));
        out.line(2, format_args!("{v4} ct state {{ invalid, untracked }} drop"));
        out.line(2, format_args!("{v4} ip daddr != @exit_blocked_v4 accept"));
        out.line(2, format_args!("{v4} reject with icmp admin-prohibited"));
        out.line(
            2,
            format_args!(
                "{head} ip6 saddr {} reject with icmpv6 admin-prohibited",
                set(&facts.exit_v6)
            ),
        );
    }
    if facts.has_member_exits() {
        let head = format!("iifname \"{}\" oifname != {ours}", DeviceId::Mesh.interface());
        let v4 = format!("{head} ip saddr {}", set(&facts.member_exit_v4));
        out.line(2, format_args!("{v4} ct state {{ invalid, untracked }} drop"));
        out.line(2, format_args!("{v4} ip daddr != @exit_blocked_v4 accept"));
        out.line(2, format_args!("{v4} reject with icmp admin-prohibited"));
        out.line(
            2,
            format_args!(
                "{head} ip6 saddr {} reject with icmpv6 admin-prohibited",
                set(&facts.member_exit_v6)
            ),
        );
    }
}

fn forwarded(out: &mut Out, inbound: &str, outbound: &str, rule: &ForwardRule) {
    let (src, dst) = (rule.src(), rule.dst());
    let head = format!("iifname \"{inbound}\" oifname \"{outbound}\"");
    let v4 = format!("{head} ip saddr {} ip daddr {}", src.v4(), dst.v4());
    let v6 = format!("{head} ip6 saddr {} ip6 daddr {}", src.v6(), dst.v6());
    ports(out, 2, &v4, &v6, rule.ports());
}

fn output(out: &mut Out, facts: &Facts, netmap: &Netmap, params: FilterParams) {
    let mesh = DeviceId::Mesh.interface();
    let in_band = params.in_band_port();
    let agents_tcp = sorted(vec![params.control_port(), params.sync_port()]);
    chain_start(out, "output");
    // Unprivileged local processes stay out of the agents' channel and away from other nodes' control and
    // sync ports. A packet without a socket, such as a reset the kernel sends, matches no `skuid` and passes.
    out.line(
        2,
        format_args!("oifname \"{mesh}\" udp dport {in_band} meta skuid != 0 drop"),
    );
    out.line(
        2,
        format_args!("oifname \"{mesh}\" udp sport {in_band} meta skuid != 0 drop"),
    );
    out.line(
        2,
        format_args!(
            "oifname \"{mesh}\" tcp dport {} meta skuid != 0 drop",
            set(&agents_tcp)
        ),
    );
    if facts.gateway {
        // What the gateway itself sends to a spoke passes the policy here, since the spoke cannot filter
        // (DESIGN.md section 8.3, point 3; ForwardDirection::GatewayToSpoke).
        let spokes = DeviceId::Gateway.interface();
        let prefix = format!("oifname \"{spokes}\" ");
        stateful(out, 2, &prefix);
        if facts.has_spoke_exits() {
            // The gateway's own errors about an exit flow (DESIGN.md section 8.3, row 138): the IPv6
            // reject reached the device only with its line in the spike of 2026-12-01. The IPv4 errors
            // arrived without theirs, which stays for an error that conntrack does not count as related.
            out.line(
                2,
                format_args!(
                    "{prefix}ip daddr {} icmp type {{ destination-unreachable, time-exceeded }} accept",
                    set(&facts.exit_v4)
                ),
            );
            out.line(
                2,
                format_args!(
                    "{prefix}ip6 daddr {} icmpv6 type destination-unreachable accept",
                    set(&facts.exit_v6)
                ),
            );
        }
        for rule in netmap.policy().compiled().forward() {
            if rule.direction() == ForwardDirection::GatewayToSpoke {
                let dst = rule.dst();
                let v4 = format!("oifname \"{spokes}\" ip daddr {}", dst.v4());
                let v6 = format!("oifname \"{spokes}\" ip6 daddr {}", dst.v6());
                ports(out, 2, &v4, &v6, rule.ports());
            }
        }
        out.line(2, format_args!("oifname \"{spokes}\" drop"));
    }
    out.line(1, "}");
}

/// The exit's source NAT (DESIGN.md section 8.3, row 138): IPv4 of the exit spokes that enters on
/// `hpk-gw0` and leaves through an interface not ours takes the address of that interface.
///
/// The kernel gives the postrouting hook the input interface of a forwarded packet, so the rule names
/// `hpk-gw0`: a LAN host that sends an exit spoke's address through the hub is not masqueraded. The chain
/// has its own first lines, since a `nat` chain hooks at the source NAT priority, not at [`PRIORITY`].
fn postrouting(out: &mut Out, facts: &Facts) {
    let ours = quoted_set(&[DeviceId::Mesh.interface(), DeviceId::Gateway.interface()]);
    out.line(1, "chain postrouting {");
    out.line(
        2,
        format_args!("type nat hook postrouting priority {NAT_PRIORITY}; policy accept;"),
    );
    if facts.has_spoke_exits() {
        out.line(
            2,
            format_args!("{} ip saddr {} masquerade", exit_head(&ours), set(&facts.exit_v4)),
        );
    }
    if facts.has_member_exits() {
        out.line(
            2,
            format_args!(
                "iifname \"{}\" oifname != {ours} ip saddr {} masquerade",
                DeviceId::Mesh.interface(),
                set(&facts.member_exit_v4)
            ),
        );
    }
    out.line(1, "}");
}

/// One element as it is, several in braces.
fn set<T: Display>(items: &[T]) -> String {
    match items {
        [one] => one.to_string(),
        _ => braced(items),
    }
}

pub(crate) fn braced<T: Display>(items: &[T]) -> String {
    let mut text = String::from("{ ");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            text.push_str(", ");
        }
        // Writing to a String cannot fail.
        let _infallible = write!(text, "{item}");
    }
    text.push_str(" }");
    text
}

fn quoted_set(names: &[&str]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    set(&quoted)
}

fn range_set(ranges: &[PortRange]) -> String {
    set(ranges)
}

/// Formats sorted disjoint IPv4 CIDRs as an `nft` set element list; `/32` hosts are written without the
/// suffix, matching `nft list`.
pub(crate) fn format_ipv4_prefixes(prefixes: &[(Ipv4Addr, u8)]) -> String {
    let formatted: Vec<String> = prefixes
        .iter()
        .map(|&(network, prefix_len)| {
            if prefix_len == 32 {
                network.to_string()
            } else {
                format!("{network}/{prefix_len}")
            }
        })
        .collect();
    braced(&formatted)
}

/// Returns `EXIT_BLOCKED_V4` combined with any IPv4 prefixes in `extra` (`1..=32`), coalesced into
/// strictly sorted, disjoint minimal CIDRs so `nft` never rejects overlapping or adjacent intervals
/// (ISSUES #82).
pub(crate) fn coalesce_ipv4_prefixes(extra: &[IpNet]) -> Vec<(Ipv4Addr, u8)> {
    let mut intervals: Vec<(u32, u32)> = EXIT_BLOCKED_V4
        .iter()
        .filter_map(|&(addr, len)| v4_interval(addr, len))
        .collect();
    for net in extra {
        if let IpAddr::V4(addr) = net.addr()
            && let Some(interval) = v4_interval(addr, net.prefix_len())
        {
            intervals.push(interval);
        }
    }
    coalesce_v4_intervals(intervals)
}

/// Returns the IPv4 prefixes in `candidates` (`1..=32`) that are not already covered by `EXIT_BLOCKED_V4`,
/// coalesced into minimal sorted disjoint `IpNet` prefixes (ISSUES #82).
pub(crate) fn public_v4_prefixes(candidates: &[(Ipv4Addr, u8)]) -> Vec<IpNet> {
    let blocked = coalesce_v4_intervals(
        EXIT_BLOCKED_V4
            .iter()
            .filter_map(|&(addr, len)| v4_interval(addr, len))
            .collect(),
    );
    let blocked_intervals: Vec<(u32, u32)> = blocked
        .into_iter()
        .filter_map(|(addr, len)| v4_interval(addr, len))
        .collect();
    let mut kept = Vec::new();
    for &(addr, len) in candidates {
        let Some((start, end)) = v4_interval(addr, len) else {
            continue;
        };
        // Subtract any overlap with `EXIT_BLOCKED_V4` so partial overlaps still block the public part.
        let mut cursor = u64::from(start);
        let limit = u64::from(end);
        for &(b_start, b_end) in &blocked_intervals {
            let bs = u64::from(b_start);
            let be = u64::from(b_end);
            if be < cursor {
                continue;
            }
            if bs > limit {
                break;
            }
            if bs > cursor
                && let (Ok(s), Ok(e)) = (u32::try_from(cursor), u32::try_from(bs - 1))
            {
                kept.push((s, e));
            }
            cursor = be.saturating_add(1);
            if cursor > limit {
                break;
            }
        }
        if cursor <= limit
            && let (Ok(s), Ok(e)) = (u32::try_from(cursor), u32::try_from(limit))
        {
            kept.push((s, e));
        }
    }
    coalesce_v4_intervals(kept)
        .into_iter()
        .filter_map(|(addr, len)| IpNet::new(IpAddr::V4(addr), len).ok())
        .collect()
}

/// Converts an IPv4 address and prefix length (`1..=32`) into its inclusive `[start, end]` range.
/// Prefix length 0 is ignored so a bogus default route never blocks the entire IPv4 space.
pub(crate) fn v4_interval(addr: Ipv4Addr, prefix_len: u8) -> Option<(u32, u32)> {
    if prefix_len == 0 || prefix_len > 32 {
        return None;
    }
    let shift = 32_u32.saturating_sub(u32::from(prefix_len));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    let start = u32::from(addr) & mask;
    let end = start | !mask;
    Some((start, end))
}

/// Merges overlapping and directly adjacent `[start, end]` IPv4 intervals and decomposes them into minimal
/// sorted disjoint CIDRs.
pub(crate) fn coalesce_v4_intervals(mut intervals: Vec<(u32, u32)>) -> Vec<(Ipv4Addr, u8)> {
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && u64::from(start) <= u64::from(*last_end).saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    let mut cidrs = Vec::with_capacity(merged.len());
    for (start, end) in merged {
        let mut cur = u64::from(start);
        let limit = u64::from(end);
        while cur <= limit {
            let max_align = if cur == 0 {
                31
            } else {
                cur.trailing_zeros().min(31)
            };
            let remaining = limit - cur + 1;
            let max_size = 63_u32.saturating_sub(remaining.leading_zeros());
            let host_bits = max_align.min(max_size).min(31);
            let prefix_len = u8::try_from(32_u32.saturating_sub(host_bits)).unwrap_or(32);
            let network = Ipv4Addr::from(u32::try_from(cur).unwrap_or(u32::MAX));
            cidrs.push((network, prefix_len));
            cur = cur.saturating_add(1_u64 << host_bits);
        }
    }
    cidrs
}

/// The text being written, with tab indentation as `nft list` prints it.
#[derive(Default)]
pub(crate) struct Out {
    pub(crate) text: String,
}

impl Out {
    pub(crate) fn line(&mut self, depth: usize, content: impl Display) {
        for _ in 0..depth {
            self.text.push('\t');
        }
        // Writing to a String cannot fail.
        let _infallible = writeln!(self.text, "{content}");
    }

    pub(crate) fn blank(&mut self) {
        self.text.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_element_stands_alone_and_several_go_in_braces() {
        assert_eq!(set(&[22_u16]), "22");
        assert_eq!(set(&[22_u16, 80]), "{ 22, 80 }");
        assert_eq!(quoted_set(&["hpk0"]), "\"hpk0\"");
        assert_eq!(quoted_set(&["hpk0", "hpk-gw0"]), "{ \"hpk0\", \"hpk-gw0\" }");
    }

    #[test]
    fn port_ranges_are_written_as_nft_reads_them() {
        let ranges = [PortRange::single(22).unwrap(), PortRange::new(80, 90).unwrap()];
        assert_eq!(range_set(&ranges), "{ 22, 80-90 }");
        assert_eq!(range_set(&[PortRange::ALL]), "1-65535");
    }

    #[test]
    fn exit_blocked_coalescing_preserves_base_and_merges_overlaps_and_siblings() {
        // Without extra prefixes, EXIT_BLOCKED_V4 round-trips identically.
        assert_eq!(coalesce_ipv4_prefixes(&[]), EXIT_BLOCKED_V4);

        let net = |s: &str, len: u8| IpNet::new(s.parse().unwrap(), len).unwrap();
        // Private prefix already inside 10.0.0.0/8 is absorbed; /0 and IPv6 are ignored.
        let extra = [
            net("10.77.0.0", 24),
            net("0.0.0.0", 0),
            net("2001:db8::", 32),
            net("198.51.100.0", 25),
            net("198.51.100.128", 25),
            net("198.51.100.42", 32),
            net("203.0.113.254", 32),
        ];
        let merged = coalesce_ipv4_prefixes(&extra);
        assert!(
            merged.contains(&(Ipv4Addr::new(198, 51, 100, 0), 24)),
            "{merged:?}"
        );
        assert!(
            !merged.contains(&(Ipv4Addr::new(198, 51, 100, 42), 32)),
            "subsumed by /24: {merged:?}"
        );
        assert!(
            merged.contains(&(Ipv4Addr::new(203, 0, 113, 254), 32)),
            "{merged:?}"
        );
        assert!(
            !merged.contains(&(Ipv4Addr::new(10, 77, 0, 0), 24)),
            "subsumed by 10.0.0.0/8: {merged:?}"
        );

        let formatted = format_ipv4_prefixes(&merged);
        assert!(formatted.contains("198.51.100.0/24"), "{formatted}");
        assert!(formatted.contains("203.0.113.254"), "{formatted}");
        assert!(!formatted.contains("203.0.113.254/32"), "{formatted}");
    }

    #[test]
    fn public_v4_prefixes_strips_private_ranges_and_keeps_connected_public_prefixes() {
        let kept = public_v4_prefixes(&[
            (Ipv4Addr::new(10, 77, 0, 1), 24),
            (Ipv4Addr::new(192, 168, 1, 10), 24),
            (Ipv4Addr::new(192, 0, 2, 1), 24),
            (Ipv4Addr::new(198, 51, 100, 5), 24),
            (Ipv4Addr::new(198, 51, 100, 99), 32),
        ]);
        assert_eq!(
            kept,
            [
                IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap(),
                IpNet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap(),
            ]
        );
    }

    #[test]
    fn coalesce_v4_intervals_never_emits_prefix_len_zero() {
        let halves = vec![
            v4_interval(Ipv4Addr::new(128, 0, 0, 0), 1).unwrap(),
            v4_interval(Ipv4Addr::UNSPECIFIED, 1).unwrap(),
        ];
        assert_eq!(
            coalesce_v4_intervals(halves),
            vec![(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1),]
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::*;

        fn contains(cidrs: &[(Ipv4Addr, u8)], ip: u32) -> bool {
            cidrs
                .iter()
                .any(|&(net, len)| v4_interval(net, len).is_some_and(|(start, end)| ip >= start && ip <= end))
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: None,
                cases: if cfg!(miri) { 8 } else { 128 },
                ..proptest::test_runner::Config::default()
            })]

            #[test]
            fn coalesced_cidrs_are_strictly_sorted_disjoint_and_cover_the_exact_same_addresses(
                inputs in proptest::collection::vec((any::<u32>(), 1_u8..=32), 0..16),
                probes in proptest::collection::vec(any::<u32>(), 0..32),
            ) {
                let raw: Vec<(Ipv4Addr, u8)> = inputs
                    .iter()
                    .map(|&(ip, len)| (Ipv4Addr::from(ip), len))
                    .collect();
                let intervals: Vec<(u32, u32)> = raw
                    .iter()
                    .filter_map(|&(ip, len)| v4_interval(ip, len))
                    .collect();
                let merged = coalesce_v4_intervals(intervals);
                // Strictly sorted and disjoint (no overlapping ranges that nft would reject).
                let mut prev_end: Option<u64> = None;
                for &(net, len) in &merged {
                    let (start, end) = v4_interval(net, len).unwrap();
                    prop_assert_eq!(u32::from(net), start);
                    if let Some(prev) = prev_end {
                        prop_assert!(u64::from(start) > prev, "overlap in {merged:?}");
                    }
                    prev_end = Some(u64::from(end));
                }
                // Exact membership equivalence on every endpoint and random probe.
                for ip in probes
                    .into_iter()
                    .chain(inputs.iter().map(|&(ip, _)| ip))
                {
                    prop_assert_eq!(contains(&raw, ip), contains(&merged, ip));
                }
            }
        }
    }
}
