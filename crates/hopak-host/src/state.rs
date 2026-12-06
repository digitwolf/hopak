//! The host part of a netmap, and of a newcomer's bootstrap tunnel: what the Linux host configures beside
//! the WireGuard peers (DESIGN.md sections 3.4, 7.1, 7.3, 8.3 and 12.2).

use std::net::{IpAddr, Ipv6Addr};

use hopak_core::defense::DefenseMode;
use hopak_core::{DeviceId, IpNet, Netmap, Route};
use hopak_proto::{NodeId, Params, Ula, inband};

use crate::filter::{FilterScript, public_v4_prefixes, render, render_bootstrap};
use crate::forwarding::ForwardFlag;
use crate::plan::RouteSpec;
use crate::uplink::{IfName, MAX_UPLINKS};

/// Default UDP port of a gateway's spoke WireGuard device (`hpk-gw0`, DESIGN.md section 5.3).
pub const DEFAULT_GW_WG_PORT: u16 = 51_820;
/// The UDP port of a node's mesh device by default, as a node record states it (DESIGN.md section 8.3).
pub const DEFAULT_WG_PORT: u16 = 51_821;
/// Default UDP port of a node's mesh PQC QUIC socket (`hpk0`, `designs/quinn-pqc-backend.md` §2).
pub const DEFAULT_QUIC_PORT: u16 = 51_822;
/// Default UDP port of a gateway's spoke PQC QUIC socket (`hpk-gw0`, `designs/quinn-pqc-backend.md` §2).
pub const DEFAULT_GW_QUIC_PORT: u16 = 51_823;
/// The control port by default, a roster parameter (DESIGN.md section 8.3).
pub const DEFAULT_CONTROL_PORT: u16 = 8765;
/// The sync port by default, a roster parameter (DESIGN.md section 8.3).
pub const DEFAULT_SYNC_PORT: u16 = 8767;
/// The DNS port, which a node answers on its loopback interface alone (DESIGN.md section 7.4).
pub const DNS_PORT: u16 = 53;

/// What nesting adds to a packet on `hpk0`: the WireGuard data header and tag, UDP and IPv6 (DESIGN.md
/// section 5.6). `hopak-core` takes it off the mesh MTU for the TCP limit of the netmap's app routes; the
/// bootstrap route does the same, and a test holds the two equal.
const NESTING_OVERHEAD: u16 = 80;
/// The IPv6 and TCP headers that the TCP limit of an IPv6 route leaves out (DESIGN.md section 5.6).
const TCP6_HEADERS: u16 = 60;

/// The ports of the implicit infrastructure rules (DESIGN.md sections 8.1 and 8.3) that the netmap does not
/// carry: the roster's control and sync ports, and the UDP port of this node's own mesh device from its
/// node record (plus an optional dedicated QUIC UDP port when PQC QUIC runs on a separate socket). The
/// in-band port is fixed by the wire format ([`inband::PORT`]) and the DNS port is 53.
///
/// The driver reads them from the same `TrustState` it built the netmap from (ISSUES #23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FilterParams {
    control: u16,
    sync: u16,
    wg: u16,
    quic: Option<u16>,
    /// Gateway spoke WireGuard port (`51820` default), active only when `netmap.gateway().is_some()`.
    gw_wg: Option<u16>,
    /// Gateway spoke PQC QUIC port (`51823` default), active only when `netmap.gateway().is_some()`.
    gw_quic: Option<u16>,
}

impl FilterParams {
    /// The ports of a roster's parameters and of this node's own record (`wg_port`).
    pub fn new(params: &Params, wg_port: u16) -> Self {
        Self::from_ports(params.control_port(), params.sync_port(), wg_port)
    }

    /// The ports given one by one, for a driver that holds them already.
    pub const fn from_ports(control_port: u16, sync_port: u16, wg_port: u16) -> Self {
        Self {
            control: control_port,
            sync: sync_port,
            wg: wg_port,
            quic: None,
            gw_wg: None,
            gw_quic: None,
        }
    }

    /// Adds a dedicated UDP port for nested/relayed post-quantum QUIC traffic beside [`Self::wg_port`].
    #[must_use]
    pub const fn with_quic_port(mut self, quic_port: u16) -> Self {
        self.quic = Some(quic_port);
        self
    }

    /// Adds the gateway spoke WireGuard UDP port (`hpk-gw0`, default `51820`) for UDP port defense.
    /// Ignored when the netmap has no gateway device.
    #[must_use]
    pub const fn with_gw_wg_port(mut self, gw_wg_port: u16) -> Self {
        self.gw_wg = Some(gw_wg_port);
        self
    }

    /// Adds the gateway spoke PQC QUIC UDP port (`hpk-gw0`, default `51823`) for UDP port defense.
    /// Ignored when the netmap has no gateway device.
    #[must_use]
    pub const fn with_gw_quic_port(mut self, gw_quic_port: u16) -> Self {
        self.gw_quic = Some(gw_quic_port);
        self
    }

    /// The TCP port of the coordinator's control listener.
    #[inline]
    pub const fn control_port(self) -> u16 {
        self.control
    }

    /// The TCP port of peer sync.
    #[inline]
    pub const fn sync_port(self) -> u16 {
        self.sync
    }

    /// The UDP port of this node's mesh device, on which nested WireGuard arrives.
    #[inline]
    pub const fn wg_port(self) -> u16 {
        self.wg
    }

    /// The optional dedicated UDP port on which nested post-quantum QUIC arrives.
    #[inline]
    pub const fn quic_port(self) -> Option<u16> {
        self.quic
    }

    /// The optional gateway spoke WireGuard UDP port (`hpk-gw0`).
    #[inline]
    pub const fn gw_wg_port(self) -> Option<u16> {
        self.gw_wg
    }

    /// The optional gateway spoke PQC QUIC UDP port (`hpk-gw0`).
    #[inline]
    pub const fn gw_quic_port(self) -> Option<u16> {
        self.gw_quic
    }

    /// The UDP port of the in-band channel between agents (DESIGN.md section 13.4).
    #[inline]
    pub const fn in_band_port(self) -> u16 {
        inband::PORT
    }
}

/// Default initial per-element auto-ban TTL written into `@udp_ban_*` by `raw_prerouting` (60 s).
pub const DEFAULT_INITIAL_BAN_TTL_S: u32 = 60;

/// Linux `nftables` rendering configuration for pre-conntrack outer UDP port defense
/// (`designs/udp-port-defense-firewall.md` §3.2).
///
/// Passed to [`HostState::from_netmap_with_defense`]; when `None` or [`DefenseMode::Off`],
/// [`HostState::filter`] emits the exact non-defense `inet hopak` table byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DefenseFilterConfig {
    /// Enforcement posture (`Enforce` or `Monitor`; `Off` disables defense rules completely).
    pub mode: DefenseMode,
    /// Active tunnel ports that receive symmetric `notrack` in `raw_prerouting` (`defense_accept`)
    /// and `raw_output` (`@defense_notrack_ports`). Resolved by [`crate::LinuxHost::detect_notrack_ports`].
    pub notrack_ports: Vec<u16>,
    /// Include RFC 1918 private LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) in
    /// `@defense_allow_v4` (default `true`; set `false` in cloud VPCs or container labs).
    pub allow_lan: bool,
    /// Extra IPv4 allowlist prefixes (own interface IPs, operator CIDRs) coalesced with loopback,
    /// link-local, `mesh4`, and optional RFC 1918.
    pub allow_v4: Vec<IpNet>,
    /// Extra IPv6 allowlist prefixes (own interface IPs, operator CIDRs) coalesced with `::1/128`,
    /// `fe80::/10`, and the mesh ULA `/48`.
    pub allow_v6: Vec<IpNet>,
    /// Initial per-element timeout in seconds written by `defense_autoban_*` (default `60`).
    /// Set-level `timeout` declarations remain compile-time constants so changing this value never
    /// triggers kernel `EEXIST` on reload.
    pub initial_ban_ttl_s: u32,
    /// Whether to emit `log prefix "..." group 88 snaplen 64` rules (`false` when `nfnetlink_log`
    /// is absent in the kernel).
    pub nflog_available: bool,
}

impl Default for DefenseFilterConfig {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Enforce,
            notrack_ports: Vec::new(),
            allow_lan: true,
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            initial_ban_ttl_s: DEFAULT_INITIAL_BAN_TTL_S,
            nflog_available: true,
        }
    }
}

/// Active Home Edge Shield LAN forwarding parameters for `table inet hopak` (`HOST-02`).
///
/// When Home Edge Shield is active (`EdgeMode::Enforce` or `EdgeMode::Monitor`), LAN packets routed
/// into `hpk0` (via `table 87` toward a Hopak `Roles::EXIT` peer) must pass `table inet hopak`'s
/// `forward` chain after `table inet hopak-edge` accepts them. Passing `None` emits the exact
/// non-edge `inet hopak` table byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeForwardConfig {
    /// Home LAN interface name (e.g., `eth1`).
    pub lan_if: IfName,
    /// Whether LAN clients are permitted to initiate connections to Hopak mesh prefixes (`mesh4` / `ula`).
    pub allow_lan_to_mesh: bool,
    /// Whether IPv6 exit tunneling (`Ipv6Mode::Tunnel`) is enabled for LAN clients.
    pub tunnel_ipv6: bool,
}

/// Whether `netmap` forwards internet exit traffic for either spoke exits (`Netmap::exits`) or
/// mesh member exits (`Netmap::member_exits`, `Roles::EXIT`).
///
/// Used consistently across host plumbing (`@exit_blocked_v4`, uplink IPv4 forwarding flags, and
/// `table inet hopak-exit`) so pure `Roles::EXIT` nodes receive identical SSRF and return-path
/// protection as spoke gateways (`HOST-01`).
#[inline]
pub fn netmap_has_any_exits(netmap: &Netmap) -> bool {
    !netmap.exits().is_empty() || !netmap.member_exits().is_empty()
}

impl Default for FilterParams {
    /// The defaults of the record and parameter fields, which the outline of DESIGN.md section 8.3 shows.
    fn default() -> Self {
        Self::from_ports(DEFAULT_CONTROL_PORT, DEFAULT_SYNC_PORT, DEFAULT_WG_PORT)
    }
}

/// One interface the host configures: a WireGuard device of the netmap and its addresses. Its MTU is set
/// by the kernel backend, which creates the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    device: DeviceId,
    addresses: Vec<IpNet>,
}

impl LinkState {
    /// Which device this is; [`DeviceId::interface`] is its name.
    #[inline]
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// The addresses on the interface, each a host prefix (DESIGN.md section 7.1).
    #[inline]
    pub fn addresses(&self) -> &[IpNet] {
        &self.addresses
    }
}

/// What the Linux host must hold for one netmap, beside the WireGuard peers: `HostNet::apply(&HostState)`
/// of DESIGN.md section 12.2.
///
/// | Part | Read with | Applied as |
/// |---|---|---|
/// | Interfaces up, and their addresses | [`Self::links`] | a difference over rtnetlink |
/// | Routes of the main table | [`Self::routes`] | a difference, under [`ROUTE_PROTOCOL`] |
/// | Table `inet hopak` | [`Self::filter`] | one `nft -f -` transaction |
/// | Forwarding flags of the interfaces | [`Self::forwarding`] | each read, and written where it differs |
/// | The uplinks of an internet exit | [`Self::uplinks`] | their IPv4 flags, under rules of their own |
///
/// [`ROUTE_PROTOCOL`]: crate::ROUTE_PROTOCOL
///
/// A newcomer, which has no netmap, holds the state of its bootstrap tunnel instead
/// ([`Self::bootstrap`]), and a member whose netmap has no peer for the coordinator host yet holds the
/// netmap's state with what the tunnel needs beside it ([`Self::with_bootstrap`]). The tunnel's route is
/// [`Self::bootstrap_route`], beside the netmap's routes.
///
/// Mesh DNS (DESIGN.md section 7.4) is not part of the value yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostState {
    links: Vec<LinkState>,
    routes: Vec<Route>,
    /// The bootstrap tunnel's route to the coordinator host's app address, when no route of the netmap
    /// covers it.
    bootstrap_route: Option<RouteSpec>,
    filter: FilterScript,
    /// The forwarding flags that must be on, sorted.
    forwarding: Vec<ForwardFlag>,
    /// Whether the netmap lists exit spokes, which want the uplinks' flags (DESIGN.md section 9.2).
    exits: bool,
    /// The uplinks whose IPv4 forwarding flag the exit wants on, sorted; empty without exit spokes.
    uplinks: Vec<IfName>,
    /// Whether the exit spokes' uplinks are not known, so the host keeps the uplink flags it owns as they
    /// are; never without exit spokes.
    uplinks_unknown: bool,
    /// Additional public IPv4 prefixes blocked for exit spokes beyond `EXIT_BLOCKED_V4` (connected public
    /// prefixes on the hub and resolved gateway public endpoint addresses, ISSUES #82); empty without exits.
    exit_blocked: Vec<IpNet>,
}

impl HostState {
    /// The host part of a netmap: the interfaces of its devices with their addresses, its routes, the
    /// filter that enforces its policy with the implicit rules of DESIGN.md section 8.1, and on a gateway
    /// or relay the forwarding flags of the interfaces that forward ([`ForwardFlag::wanted_by`]).
    pub fn from_netmap(netmap: &Netmap, params: FilterParams) -> Self {
        Self::from_netmap_with_defense(netmap, params, None)
    }

    /// As [`Self::from_netmap`], with optional pre-conntrack UDP port defense rules
    /// (`designs/udp-port-defense-firewall.md` §3.2). Passing `None` or [`DefenseMode::Off`] emits the
    /// exact non-defense `inet hopak` table byte-for-byte.
    pub fn from_netmap_with_defense(
        netmap: &Netmap,
        params: FilterParams,
        defense: Option<&DefenseFilterConfig>,
    ) -> Self {
        Self::from_netmap_with_options(netmap, params, defense, None)
    }

    /// As [`Self::from_netmap_with_defense`], with optional active Home Edge Shield LAN-to-`hpk0`
    /// forwarding parameters (`HOST-02`). Passing `edge = None` emits the exact non-edge `inet hopak`
    /// table byte-for-byte.
    pub fn from_netmap_with_options(
        netmap: &Netmap,
        params: FilterParams,
        defense: Option<&DefenseFilterConfig>,
        edge: Option<&EdgeForwardConfig>,
    ) -> Self {
        let links = [Some(netmap.mesh()), netmap.gateway()]
            .into_iter()
            .flatten()
            .map(|device| LinkState {
                device: device.id(),
                addresses: device.addresses().to_vec(),
            })
            .collect();
        Self {
            links,
            routes: netmap.routes().to_vec(),
            bootstrap_route: None,
            filter: render(netmap, params, defense, &[], edge),
            forwarding: ForwardFlag::wanted_by(netmap),
            exits: netmap_has_any_exits(netmap),
            uplinks: Vec::new(),
            uplinks_unknown: false,
            exit_blocked: Vec::new(),
        }
    }

    /// Whether this host state's filter carries pre-conntrack UDP port defense chains and sets.
    #[inline]
    pub fn has_defense(&self) -> bool {
        self.filter.has_defense()
    }

    /// The host part of a newcomer's bootstrap tunnel (DESIGN.md section 3.4), for a node that has no
    /// netmap: `hpk0` with the node's app IPv6 address and no IPv4 address, since no roster lists the node
    /// yet; a route to the coordinator host's app address through `hpk0`, with the MTU and TCP limit of the
    /// netmap's app routes; and a filter that lets the agent's control stream out to that address and port
    /// and its replies in, and nothing else on `hpk0` either way ([`BootstrapHost`] has the rules). It
    /// forwards nothing, so it wants no forwarding flag on.
    pub fn bootstrap(tunnel: &BootstrapHost) -> Self {
        Self {
            links: vec![LinkState {
                device: DeviceId::Mesh,
                addresses: vec![IpNet::from(tunnel.address())],
            }],
            routes: Vec::new(),
            bootstrap_route: Some(tunnel.route()),
            filter: render_bootstrap(tunnel),
            forwarding: Vec::new(),
            exits: false,
            uplinks: Vec::new(),
            uplinks_unknown: false,
            exit_blocked: Vec::new(),
        }
    }

    /// The state of a netmap, built by [`Self::from_netmap`], with what the bootstrap tunnel needs beside it
    /// while the netmap has no peer for the coordinator host (DESIGN.md section 3.4, ISSUES #43): the
    /// tunnel's route, unless a route of the netmap through `hpk0` covers the coordinator host's address,
    /// as the netmap's app IPv6 route does.
    ///
    /// The rest is the netmap's. Its `hpk0` carries the node's app IPv6 address, the tunnel's own, and
    /// its filter lets the agent's control stream out, since only unprivileged sockets are kept from the
    /// control port, and the replies in, by the stateful rule (DESIGN.md section 8.3).
    #[must_use]
    pub fn with_bootstrap(mut self, tunnel: &BootstrapHost) -> Self {
        let coordinator = IpAddr::V6(tunnel.coordinator());
        let covered = self
            .routes
            .iter()
            .any(|route| route.device() == DeviceId::Mesh && route.dst().contains(coordinator));
        self.bootstrap_route = (!covered).then(|| tunnel.route());
        self
    }

    /// The state with the uplinks of the internet exit (DESIGN.md section 9.2, row 138): the interfaces of
    /// the main table's IPv4 default route with the lowest metric, which the agent reads
    /// ([`LinuxHost::default_route_interfaces`]) or a test gives. They are kept only while the netmap lists
    /// exit spokes ([`Netmap::exits`]); otherwise the state is the one [`Self::from_netmap`] built, and
    /// wants no uplink. Sorted, without duplicates, and at most [`MAX_UPLINKS`] of them.
    ///
    /// [`LinuxHost::default_route_interfaces`]: crate::LinuxHost::default_route_interfaces
    #[must_use]
    pub fn with_uplinks(mut self, uplinks: &[IfName]) -> Self {
        self.uplinks = if self.exits {
            let mut uplinks = uplinks.to_vec();
            uplinks.sort_unstable();
            uplinks.dedup();
            uplinks.truncate(MAX_UPLINKS);
            uplinks
        } else {
            Vec::new()
        };
        self.uplinks_unknown = false;
        self
    }

    /// The state for exit spokes whose uplinks are not known (DESIGN.md section 9.2, row 138), as when no
    /// reading of the default route has succeeded since the agent started: the host writes and clears no
    /// uplink flag, keeps those it owns as they are, and still checks that table `inet hopak-exit` names
    /// them ([`LinuxHost::apply`]). An empty list of uplinks ([`Self::with_uplinks`]) means there is no
    /// default route, and clears the flags owned. Without exit spokes the state is the one
    /// [`Self::from_netmap`] built.
    ///
    /// [`LinuxHost::apply`]: crate::LinuxHost::apply
    #[must_use]
    pub fn with_uplinks_unknown(mut self) -> Self {
        self.uplinks = Vec::new();
        self.uplinks_unknown = self.exits;
        self
    }

    /// Adds host-connected public IPv4 prefixes and resolved gateway public endpoint addresses that exit
    /// spokes may not reach through this gateway (ISSUES #82).
    ///
    /// Kept only while the netmap lists exit spokes; IPv6 entries, `/0` prefixes, and prefixes already
    /// covered by `EXIT_BLOCKED_V4` are filtered out and the remaining IPv4 prefixes are coalesced into
    /// `@exit_blocked_v4`.
    #[must_use]
    pub fn with_exit_blocked(mut self, prefixes: &[IpNet]) -> Self {
        if !self.exits {
            self.exit_blocked.clear();
            return self;
        }
        let candidates: Vec<(std::net::Ipv4Addr, u8)> = prefixes
            .iter()
            .filter_map(|net| match net.addr() {
                IpAddr::V4(addr) => Some((addr, net.prefix_len())),
                IpAddr::V6(_) => None,
            })
            .collect();
        self.exit_blocked = public_v4_prefixes(&candidates);
        self.filter = self.filter.with_exit_blocked(&self.exit_blocked);
        self
    }

    /// Additional public IPv4 prefixes blocked for exit spokes beyond `EXIT_BLOCKED_V4` (ISSUES #82).
    #[inline]
    pub fn exit_blocked(&self) -> &[IpNet] {
        &self.exit_blocked
    }

    /// The interfaces: the mesh device, and the spoke device on a gateway.
    #[inline]
    pub fn links(&self) -> &[LinkState] {
        &self.links
    }

    /// The routes of the netmap in the main table (DESIGN.md section 7.3). The bootstrap tunnel's route is
    /// not among them: [`Self::bootstrap_route`].
    #[inline]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The destination of the bootstrap tunnel's route, the coordinator host's app address as a /128
    /// through `hpk0`, when the state holds one beside the netmap's routes ([`Self::bootstrap`],
    /// [`Self::with_bootstrap`]). It has the MTU and TCP limit of the netmap's app routes.
    #[inline]
    pub fn bootstrap_route(&self) -> Option<IpNet> {
        self.bootstrap_route.map(|route| route.dst)
    }

    /// Every route of the state as the host compares it: the netmap's, then the bootstrap tunnel's.
    pub(crate) fn route_specs(&self) -> impl Iterator<Item = RouteSpec> + '_ {
        self.routes
            .iter()
            .map(RouteSpec::from)
            .chain(self.bootstrap_route)
    }

    /// The filter (DESIGN.md section 8.3).
    #[inline]
    pub fn filter(&self) -> &FilterScript {
        &self.filter
    }

    /// The forwarding flags that must be on (DESIGN.md sections 6.7 and 9.2), sorted: on a gateway both
    /// flags of `hpk0` and `hpk-gw0`, otherwise none. Every other flag of the host is left alone, but one
    /// that an earlier state of the same run wanted, which [`LinuxHost::apply`] clears.
    ///
    /// [`LinuxHost::apply`]: crate::LinuxHost::apply
    #[inline]
    pub fn forwarding(&self) -> &[ForwardFlag] {
        &self.forwarding
    }

    /// The uplinks whose IPv4 forwarding flag the internet exit wants on ([`Self::with_uplinks`]): the
    /// masqueraded replies to the exit spokes arrive there, and IPv4 asks the flag of the interface a packet
    /// arrives on (DESIGN.md section 9.2, row 138). Empty unless the netmap lists exit spokes. The host
    /// writes such a flag only where it reads 0, and then owns it ([`crate::Uplinks`] has the rules).
    #[inline]
    pub fn uplinks(&self) -> &[IfName] {
        &self.uplinks
    }

    /// Whether the exit spokes' uplinks are not known ([`Self::with_uplinks_unknown`]): the host keeps the
    /// uplink flags it owns as they are. Never without exit spokes.
    #[inline]
    pub fn uplinks_unknown(&self) -> bool {
        self.uplinks_unknown
    }
}

/// What a newcomer's bootstrap tunnel needs of the host (DESIGN.md section 3.4): the node is an open invite,
/// or holds no roster yet, and talks to the coordinator host the join token names through `hpk0` alone.
///
/// - **Address.** `hpk0` carries the node's app IPv6 address as a /128, and no IPv4 address, which only a
///   roster gives.
/// - **Route.** The coordinator host's app IPv6 address as a /128 through `hpk0`, under
///   [`ROUTE_PROTOCOL`], with the mesh MTU and the TCP limit of the netmap's app IPv6 route.
/// - **Filter, in.** On `hpk0`, replies to the node's own address pass (the stateful rule of DESIGN.md
///   section 8.1); IPv4 and everything else is dropped.
/// - **Filter, out.** On `hpk0`, TCP to the coordinator host's address and control port passes unless an
///   unprivileged user's socket sent it; everything else is dropped.
/// - **Filter, forward.** Nothing passes in or out through `hpk0`.
///
/// Everything not on `hpk0` is left to ufw, as the netmap's table leaves it. Packets without a socket, the
/// resets and acknowledgements the kernel sends for a closed stream, pass to the control port as they do
/// in the netmap's table: only the agent's sockets can have opened a stream there, and a reset the kernel
/// keeps back leaves the coordinator's half of each closed attempt open until it times out.
///
/// [`ROUTE_PROTOCOL`]: crate::ROUTE_PROTOCOL
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapHost {
    ula: Ula,
    me: NodeId,
    coordinator: NodeId,
    mtu: u16,
    control_port: u16,
}

impl BootstrapHost {
    /// The tunnel of node `me` to the coordinator host `coordinator`, in the mesh whose ULA prefix is
    /// `ula`, under the roster parameters `params` if the node holds a roster, and the defaults otherwise:
    /// the least mesh MTU, [`Params::MIN_MTU`], and [`DEFAULT_CONTROL_PORT`].
    pub fn new(ula: Ula, me: NodeId, coordinator: NodeId, params: Option<&Params>) -> Self {
        Self {
            ula,
            me,
            coordinator,
            mtu: params.map(Params::mtu).unwrap_or(Params::MIN_MTU),
            control_port: params.map(Params::control_port).unwrap_or(DEFAULT_CONTROL_PORT),
        }
    }

    /// The mesh's ULA prefix.
    #[inline]
    pub const fn ula(&self) -> Ula {
        self.ula
    }

    /// This node, the invite's node id.
    #[inline]
    pub const fn me(&self) -> NodeId {
        self.me
    }

    /// This node's app IPv6 address, which `hpk0` carries.
    #[inline]
    pub const fn address(&self) -> Ipv6Addr {
        self.ula.app(self.me)
    }

    /// The coordinator host's app IPv6 address, which the route and the filter name.
    #[inline]
    pub const fn coordinator(&self) -> Ipv6Addr {
        self.ula.app(self.coordinator)
    }

    /// The mesh MTU, which the route carries.
    #[inline]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// The TCP maximum segment size the route advertises: the mesh MTU less the nesting and the IPv6 and
    /// TCP headers, as on the netmap's app IPv6 route (DESIGN.md section 5.6).
    #[inline]
    pub const fn advmss(&self) -> u16 {
        self.mtu
            .saturating_sub(NESTING_OVERHEAD)
            .saturating_sub(TCP6_HEADERS)
    }

    /// The TCP port of the coordinator's control listener.
    #[inline]
    pub const fn control_port(&self) -> u16 {
        self.control_port
    }

    /// The route to the coordinator host: its app address as a /128 through `hpk0`, with the mesh MTU and
    /// the TCP limit of an app IPv6 route of the netmap.
    fn route(&self) -> RouteSpec {
        RouteSpec {
            dst: IpNet::from(self.coordinator()),
            device: Some(DeviceId::Mesh),
            src: None,
            mtu: Some(self.mtu),
            advmss: Some(self.advmss()),
        }
    }
}

#[cfg(test)]
mod tests {
    use hopak_proto::MeshId;

    use super::*;

    fn node(id: u32) -> NodeId {
        NodeId::try_from(id).unwrap()
    }

    fn tunnel() -> BootstrapHost {
        let ula = Ula::from_mesh_id(&MeshId::from_bytes([7; 32]));
        BootstrapHost::new(ula, node(30), node(1), None)
    }

    #[test]
    fn the_bootstrap_state_holds_the_own_address_and_the_route_to_the_coordinator_host_alone() {
        let tunnel = tunnel();
        let state = HostState::bootstrap(&tunnel);
        let [link] = state.links() else {
            panic!("{state:?}");
        };
        assert_eq!(link.device(), DeviceId::Mesh);
        assert_eq!(link.addresses(), [IpNet::from(tunnel.address())]);
        assert_eq!(state.routes(), []);
        let routes: Vec<RouteSpec> = state.route_specs().collect();
        assert_eq!(
            routes,
            [RouteSpec {
                dst: IpNet::from(tunnel.coordinator()),
                device: Some(DeviceId::Mesh),
                src: None,
                mtu: Some(1280),
                advmss: Some(1140),
            }]
        );
        assert_eq!(state.bootstrap_route(), Some(IpNet::from(tunnel.coordinator())));
        assert_eq!(state.forwarding(), []);
        assert!(tunnel.address().segments()[7] == 30 && tunnel.coordinator().segments()[7] == 1);
    }

    #[test]
    fn before_a_roster_the_tunnel_takes_the_least_mesh_mtu_and_the_default_control_port() {
        let tunnel = tunnel();
        assert_eq!(
            (tunnel.mtu(), tunnel.control_port()),
            (Params::MIN_MTU, DEFAULT_CONTROL_PORT)
        );
        assert_eq!(tunnel.advmss(), Params::MIN_MTU - 140);
    }
}
