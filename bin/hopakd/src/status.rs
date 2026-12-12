//! The status document the agent hands the command line (DESIGN.md section 15.5): what `hopak status
//! --json` prints, and what `hopak status`, `device ls` and `doctor` read. It names keys by their public
//! halves and never holds a secret.

use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV6};
use std::path::Path;

use hopak_core::defense::{DefenseMode, NotrackPolicy};
use hopak_core::dns::Zone;
use hopak_core::path::PathState;
use hopak_core::{DeviceId, Netmap, NetmapError, Peer, PeerKind, PeerStats, WgError};
use hopak_host::{ForwardFlag, Forwarding, IfName, Uplinks, server_arg};
use hopak_proto::{
    Candidate, KEY_MAX_LIFETIME_SECS, KEY_ROTATION_SECS, KeyLifecycle, MeshId, NodeId, RosterHash, Serial,
    WallTime, WgPublicKey, chain,
};
use hopak_trust::{FreshnessVerdict, Psk, SpokeStanding, TrustState, Verified};
use serde_json::{Value, json};

use crate::agent::{BindFault, CacheFile, CacheStatus, LinkDns, Refusals, RosterFrom};
use crate::cache::Generation;
use crate::endpoints::first_endpoint;
use crate::freshness;
use crate::join::{Bootstrap, EnrolmentView, KeyInUse};
use crate::metrics::{DefenseMetrics, DefensePortRole, Metrics};
use crate::path::{path_state_detail, path_state_label, path_state_relay, path_state_round};
use crate::prepare::PreparedView;
use crate::record::Ports;
use crate::state::NodeKeys;
use crate::text::hex;
use crate::tunnel::{TunnelSettings, compiled_backends};

/// A day in seconds.
const DAY: u64 = 86_400;
/// How long before a spoke's expiry `status` and `doctor` start to show the days left (section 9.3).
pub const EXPIRY_WARNING_DAYS: u64 = 30;

/// A fresh snapshot of each device, or why it could not be read: `hpk0`'s, then `hpk-gw0`'s.
pub(crate) type Snapshots = [(DeviceId, Result<Vec<PeerStats>, WgError>); 2];

/// What the status is made of: borrowed from the driver for one rendering.
#[derive(Debug)]
pub(crate) struct View<'a> {
    /// The node's keys; only their public halves are shown.
    pub(crate) keys: &'a NodeKeys,
    /// When `keys.mesh` was issued (used for 90-day rotation / 360-day expiry lifecycle).
    pub(crate) mesh_key_issued_at: Option<WallTime>,
    /// Optional staged next mesh WireGuard public key for two-phase key rotation.
    pub(crate) next_mesh_key: Option<WgPublicKey>,
    /// The ports of the two devices.
    pub(crate) ports: Ports,
    /// The mesh and the node id, once `init` or `join` wrote the anchor or the join file.
    pub(crate) me: Option<(MeshId, NodeId)>,
    /// The join that runs, or how it ended since the agent started.
    pub(crate) enrolment: Option<EnrolmentView<'a>>,
    /// The bootstrap tunnel of a newcomer, with the key in use, while the netmap has no peer for the
    /// coordinator host.
    pub(crate) bootstrap: Option<(Bootstrap, KeyInUse)>,
    /// The verified state.
    pub(crate) state: Option<&'a TrustState>,
    /// The netmap applied last.
    pub(crate) netmap: Option<&'a Netmap>,
    /// Why there is no netmap, or why it is kept.
    pub(crate) netmap_error: Option<&'a NetmapError>,
    /// Why the devices are not at the netmap.
    pub(crate) apply_error: Option<&'a str>,
    /// How the cache was read at start.
    pub(crate) cache: &'a CacheStatus,
    /// The newest generation on disk: restored at start or written since.
    pub(crate) cache_file: Option<CacheFile>,
    /// Why the cache was last not written.
    pub(crate) cache_error: Option<&'a str>,
    /// The spoke keys held.
    pub(crate) psks: &'a BTreeMap<NodeId, Psk>,
    /// The devices prepared here for the authority machine to sign (DESIGN.md section 9.1, shape 2).
    pub(crate) prepared: Vec<PreparedView>,
    /// The stream to the coordinator.
    pub(crate) coordinator: CoordView<'a>,
    /// Fresh snapshots of the devices, when the agent drives them.
    pub(crate) snapshots: Option<&'a Snapshots>,
    /// The forwarding flags.
    pub(crate) forwarding: ForwardingView<'a>,
    /// The uplinks and their flags of the internet exit.
    pub(crate) exit: ExitView<'a>,
    /// Signed objects refused since start, from the network and the admin socket.
    pub(crate) refused: u64,
    /// The same, by where they came from.
    pub(crate) refused_from: Refusals,
    /// Stored objects that did not verify again when the cache was read at start.
    pub(crate) cache_refused: u64,
    /// Where the roster in force came from.
    pub(crate) roster_from: Option<RosterFrom>,
    /// The gossip and the sync sessions.
    pub(crate) gossip: GossipView<'a>,
    /// Per-peer path states and own candidates from `PathManager` (DESIGN.md section 6, ISSUES #97).
    pub(crate) paths: PathsView,
    /// The next time the netmap changes by the clock alone.
    pub(crate) next_expiry: Option<WallTime>,
    /// The wall clock.
    pub(crate) now: WallTime,
    /// The agent's timings and counts (decision-log row 137).
    pub(crate) metrics: &'a Metrics,
    /// Mesh DNS.
    pub(crate) dns: DnsView<'a>,
    /// The active mesh tunnel backend and PQC certificate mode.
    pub(crate) tunnel: &'a TunnelSettings,
    /// Live TCP/443 fallback carrier telemetry when `hpk0` runs `QuinnBackend`.
    pub(crate) tcp_fallback: Option<TcpFallbackView>,
    /// Verified per-peer SPV postures and bounded SPV rejection diagnostics (DESIGN.md section 10.4).
    pub(crate) posture: PostureView,
    /// Aggregate adaptive UDP port defense telemetry (never exposes raw source IPs).
    pub(crate) defense: DefenseView,
    /// Optional Home Edge Shield summary (present whenever `edge.mode != off`).
    pub(crate) edge: Option<Value>,
}

/// Live Security Posture Verification (SPV) snapshot rendered as `"spv"` in `status --json`: the
/// verified posture of every authenticated peer and the newest rejections of the local policy.
///
/// Fields hold already-rendered text so this module stays free of the `backend-quinn` feature gate.
/// Peers are named by an eight-hex-digit key fingerprint, never by their full key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PostureView {
    /// Verified postures of authenticated peers, ordered by peer key.
    pub(crate) peers: Vec<PeerPostureView>,
    /// SPV rejections of the local policy, newest first (at most 64).
    pub(crate) rejections: Vec<PostureRejectionView>,
}

/// The verified SPV claims of one authenticated peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerPostureView {
    /// Eight-hex-digit fingerprint of the peer's mesh key.
    pub(crate) peer: String,
    /// Hardware `RoT` claim (`tpm2`, `software`, ...), if the certificate carried SPV claims.
    pub(crate) rot: Option<String>,
    /// OS claim (`linux:6.12.4`, ...).
    pub(crate) os: Option<String>,
    /// Attestation level claim (`self-reported`, `hardware-attested`, `measured-boot`).
    pub(crate) attestation: Option<String>,
    /// Posture rotation epoch claim.
    pub(crate) epoch: Option<u64>,
    /// Operational roles the peer's certificate carries.
    pub(crate) roles: Vec<String>,
}

/// One peer the local SPV policy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PostureRejectionView {
    /// Eight-hex-digit fingerprint of the refused peer's mesh key.
    pub(crate) peer: String,
    /// What the policy objected to, in words.
    pub(crate) violation: String,
    /// Hardware `RoT` the peer reported, if verified.
    pub(crate) rot: Option<String>,
    /// OS the peer reported, if verified.
    pub(crate) os: Option<String>,
    /// Unix time of the refusal.
    pub(crate) at: u64,
}

/// Live TCP/443 fallback carrier snapshot rendered under `"tunnel"` in `status --json`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct TcpFallbackView {
    /// Bound local TCP/443 fallback listener address, if listening.
    pub(crate) listen_addr: Option<String>,
    /// Number of peers currently routed over TCP/443 fallback.
    pub(crate) active_peers: usize,
    /// Total UDP-to-TCP/443 failover transitions since daemon start.
    pub(crate) failover_switches: u64,
    /// Total hitless TCP/443-to-UDP recoveries since daemon start.
    pub(crate) udp_recoveries: u64,
    /// Total unauthenticated HTTPS probes served the `404 Not Found` decoy.
    pub(crate) decoy_responses: u64,
    /// Total rejected TCP/443 upgrade attempts.
    pub(crate) rejected_upgrades: u64,
}

/// Aggregate snapshot of the UDP port defense subsystem for `status --json` and `DefenseStatusReply`
/// (`designs/udp-port-defense-firewall.md` §3.3). Never includes raw source IP addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefenseView {
    /// Enforcement posture (`enforce`, `monitor`, or `off`).
    pub(crate) mode: DefenseMode,
    /// Configured `notrack` policy (`auto`, `always`, or `never`).
    pub(crate) notrack: NotrackPolicy,
    /// Active tunnel ports currently placed in `@defense_notrack_ports`.
    pub(crate) notrack_effective: Vec<u16>,
    /// Whether `nfnetlink_log` group 88 telemetry is active.
    pub(crate) nflog_active: bool,
    /// Whether RFC 1918 LAN prefixes are included in the allowlist.
    pub(crate) allow_lan: bool,
    /// Protected local UDP ports currently armed in Flood Mode.
    pub(crate) flood_ports: Vec<u16>,
    /// Active Tier-1 confirmed peer `(ip, port)` endpoints in `@known_peer_ep_*`.
    pub(crate) known_peer_endpoints: usize,
    /// Active Tier-2 known peer IP immunity entries in `@known_peer_*`.
    pub(crate) known_peer_ips: usize,
    /// Closed-label defense counts and stage totals.
    pub(crate) metrics: DefenseMetrics,
}

/// What the status shows of the forwarding flags (DESIGN.md sections 6.7 and 9.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ForwardingView<'a> {
    /// What the host adapter keeps of them, when the agent drives devices.
    pub(crate) host: Option<&'a Forwarding>,
    /// When the agent last found one reset behind it.
    pub(crate) last_reset_at: Option<WallTime>,
}

/// What the status shows of the internet exit beside the netmap's exit spokes (DESIGN.md section 9.2,
/// decision-log row 138).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExitView<'a> {
    /// The uplinks the last build of a netmap with an exit spoke was given or read; `None` while the netmap
    /// lists none, as the agent then keeps none, and while it cannot know them.
    pub(crate) uplinks: Option<&'a UplinkScan>,
    /// What the host adapter keeps of the uplink flags, when the agent drives devices.
    pub(crate) host: Option<&'a Uplinks>,
}

/// Where the uplinks of the internet exit came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UplinksFrom {
    /// The host adapter read the interfaces of the default route.
    Read,
    /// The caller gave them ([`crate::Agent::with_uplinks`]).
    Given,
}

impl UplinksFrom {
    /// The source, as `status` names it.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Given => "given",
        }
    }
}

/// The uplinks of the internet exit that the last build of a netmap with an exit spoke was given or read
/// (DESIGN.md section 9.2, decision-log row 138).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UplinkScan {
    /// The interfaces, in rising order: none without an IPv4 default route; `None` while no read has
    /// succeeded.
    pub(crate) names: Option<Vec<IfName>>,
    /// Where they came from.
    pub(crate) from: UplinksFrom,
    /// Why the last read failed, with the whole chain; the names are then those of the read before.
    pub(crate) error: Option<String>,
}

impl UplinkScan {
    /// The names a caller gave.
    pub(crate) const fn given(names: Vec<IfName>) -> Self {
        Self {
            names: Some(names),
            from: UplinksFrom::Given,
            error: None,
        }
    }

    /// The names a reading of the default route found.
    pub(crate) const fn read(names: Vec<IfName>) -> Self {
        Self {
            names: Some(names),
            from: UplinksFrom::Read,
            error: None,
        }
    }

    /// A reading of the default route that failed with `error`, the whole chain, after `last`: the names
    /// of the last reading that succeeded stay, and there are none before the first.
    pub(crate) fn failed(last: Option<&Self>, error: String) -> Self {
        Self {
            names: last
                .filter(|last| last.from == UplinksFrom::Read)
                .and_then(|last| last.names.clone()),
            from: UplinksFrom::Read,
            error: Some(error),
        }
    }
}

/// When the agent last found a forwarding flag reset behind it (DESIGN.md section 6.7). The host adapter
/// counts the resets since start, and the count only rises, so a count above the one noted last is a reset
/// found since: [`Self::note`] stamps it with the time of the look that read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResetLog {
    seen: u64,
    last_at: Option<WallTime>,
}

impl ResetLog {
    /// Notes the host adapter's count of resets, read at `now`.
    pub(crate) fn note(&mut self, resets: u64, now: WallTime) {
        if resets > self.seen {
            self.seen = resets;
            self.last_at = Some(now);
        }
    }

    /// When a reset was last found, if one was.
    pub(crate) const fn last_at(self) -> Option<WallTime> {
        self.last_at
    }
}

/// Counts of the in-band socket and the sync listener since start (DESIGN.md section 13.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct GossipCounters {
    /// Datagrams that arrived.
    pub(crate) datagrams_in: u64,
    /// Datagrams from anything but a member with full access and port 8766, not looked at.
    pub(crate) ignored: u64,
    /// Datagrams that did not decode, rejected whole.
    pub(crate) rejected: u64,
    /// Datagrams of a type the agent does not handle yet.
    pub(crate) unhandled: u64,
    /// Path-manager in-band datagrams received (`Probe`, `ProbeAck`, `PathOffer`, `PathAnswer`, `Commit`,
    /// `CommitAck`).
    pub(crate) path_in: u64,
    /// `Head` datagrams sent.
    pub(crate) heads_sent: u64,
    /// Path-manager in-band datagrams sent.
    pub(crate) path_sent: u64,
    /// Datagrams the socket did not take.
    pub(crate) send_errors: u64,
    /// Sync streams closed at once: from no member peer, or over the limit of sessions.
    pub(crate) streams_refused: u64,
}

/// What the agent noted of one peer since start, with its wall-clock times.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeerLog {
    /// The last `Head` sent to the peer: when, and its serial.
    pub(crate) head_sent: Option<(WallTime, Serial)>,
    /// The last `Head` from the peer: when, its serial and its hash.
    pub(crate) head_received: Option<(WallTime, Serial, RosterHash)>,
    /// Sync sessions this agent opened to the peer.
    pub(crate) syncs_out: u64,
    /// Sync sessions the peer opened to this agent.
    pub(crate) syncs_in: u64,
    /// How the last session with the peer ended, either way.
    pub(crate) last_sync: Option<LastSync>,
}

/// How a sync session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LastSync {
    /// When.
    pub(crate) at: WallTime,
    /// `out` or `in`.
    pub(crate) dir: &'static str,
    /// Rosters it brought that changed the state.
    pub(crate) rosters: usize,
    /// Records it brought that changed the state.
    pub(crate) records: usize,
    /// Objects it brought that the rules refused.
    pub(crate) refused: usize,
    /// Why it ended early, if it did.
    pub(crate) error: Option<String>,
}

/// One peer of the gossip.
#[derive(Debug)]
pub(crate) struct GossipPeerView<'a> {
    pub(crate) node: NodeId,
    pub(crate) live: bool,
    pub(crate) syncing: bool,
    pub(crate) failures: u32,
    /// The serial the peer claims and the node has not reached, while a sync for it is due or runs.
    pub(crate) claim: Option<Serial>,
    pub(crate) log: Option<&'a PeerLog>,
}

/// What the status shows of the gossip and peer sync (DESIGN.md sections 4.3 and 10.3, decision-log row
/// 131).
#[derive(Debug)]
pub(crate) struct GossipView<'a> {
    pub(crate) in_band: Option<SocketAddrV6>,
    pub(crate) in_band_error: Option<&'a str>,
    pub(crate) in_band_holder: Option<&'a str>,
    pub(crate) sync: Option<SocketAddrV6>,
    pub(crate) sync_error: Option<&'a str>,
    pub(crate) sync_holder: Option<&'a str>,
    /// When the agent started: every time below is of this run.
    pub(crate) since: Option<WallTime>,
    pub(crate) peers: Vec<GossipPeerView<'a>>,
    pub(crate) counters: GossipCounters,
    pub(crate) sessions_in: usize,
    pub(crate) sessions_out: usize,
}

/// One peer's path state as reported by [`hopak_core::path::PathManager`] (DESIGN.md section 6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathPeerView {
    /// The peer's node id.
    pub(crate) node: NodeId,
    /// The peer's current [`PathState`].
    pub(crate) state: PathState,
}

/// Snapshot of [`hopak_core::path::PathManager`] for `status` JSON (ISSUES #97).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PathsView {
    /// Current candidate generation epoch.
    pub(crate) epoch: u64,
    /// This node's current candidate list.
    pub(crate) candidates: Vec<Candidate>,
    /// Per-peer path states in node-id order.
    pub(crate) peers: Vec<PathPeerView>,
}

impl PathsView {
    /// Looks up the [`PathState`] of `node`.
    pub(crate) fn state(&self, node: NodeId) -> Option<PathState> {
        self.peers
            .iter()
            .find(|peer| peer.node == node)
            .map(|peer| peer.state)
    }
}

/// Counts of the DNS responder since start (DESIGN.md section 7.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DnsCounters {
    /// Datagrams that arrived.
    pub(crate) queries: u64,
    /// Answers with a record.
    pub(crate) records: u64,
    /// Answers without a record for a name that exists.
    pub(crate) no_data: u64,
    /// Answers that no node has the name.
    pub(crate) nxdomain: u64,
    /// Refusals of names outside the mesh's zones.
    pub(crate) refused: u64,
    /// Queries the responder does not handle or could not read, answered with an error.
    pub(crate) malformed: u64,
    /// Datagrams that were no query to answer: shorter than a header, over 512 bytes, or a response.
    pub(crate) dropped: u64,
    /// Answers the socket did not take.
    pub(crate) send_errors: u64,
}

/// What the status shows of what systemd-resolved was told about `hpk0`.
#[derive(Debug)]
pub(crate) enum ResolverView<'a> {
    /// The agent runs no `resolvectl`.
    Unmanaged,
    /// Nothing is set: the responder is not bound.
    Off,
    /// No systemd-resolved on this host.
    Absent,
    /// Set since `at`.
    Set { link: &'a LinkDns, at: WallTime },
    /// The last attempt failed at `at`.
    Failed {
        link: &'a LinkDns,
        error: &'a str,
        at: WallTime,
    },
}

/// What the status shows of mesh DNS (DESIGN.md section 7.4, decision-log rows 145 to 148).
#[derive(Debug)]
pub(crate) struct DnsView<'a> {
    /// The names, once the agent holds a roster.
    pub(crate) zone: Option<&'a Zone>,
    /// Where the responder is bound.
    pub(crate) listen: Vec<SocketAddr>,
    /// The binds that failed at the last attempt.
    pub(crate) faults: &'a [BindFault],
    pub(crate) resolver: ResolverView<'a>,
    pub(crate) counters: DnsCounters,
}

/// What the status shows of the stream to the coordinator (DESIGN.md sections 4.2 and 4.6).
#[derive(Debug)]
pub(crate) struct CoordView<'a> {
    /// The coordinator's agent socket on this host, as configured.
    pub(crate) socket: &'a Path,
    /// `unix` on the coordinator host, `tcp` on any other, none without a stream to open.
    pub(crate) transport: Option<&'static str>,
    /// Where the stream goes: the socket, or the coordinator host's app address and control port.
    pub(crate) address: Option<String>,
    /// The coordinator host, when it is another node.
    pub(crate) host: Option<NodeId>,
    /// Since when the stream is up: open on the socket, established on TCP.
    pub(crate) connected_at: Option<WallTime>,
    /// The roster serial the coordinator holds: from its last `Hello` on the socket, the control client's
    /// belief on TCP.
    pub(crate) roster_serial: Option<u64>,
    /// When the coordinator's `Hello` gave that serial, on the socket.
    pub(crate) heads_at: Option<WallTime>,
    /// The coordinator's wall clock, on TCP.
    pub(crate) server_time: Option<WallTime>,
    /// Why there is no stream to a coordinator at all.
    pub(crate) reason: Option<String>,
    /// Why the last attempt failed or the last session ended.
    pub(crate) error: Option<&'a str>,
    /// The last notice the coordinator sent.
    pub(crate) notice: Option<&'a str>,
    /// Where the hand-over of the control listener stands, on the coordinator host.
    pub(crate) listener: Option<String>,
}

/// The status document.
pub(crate) fn render(view: &View<'_>) -> Value {
    let state = view.state;
    let roster = state.and_then(TrustState::roster).map(Verified::object);
    let me = view.me.map(|(_, node)| node);
    let member = me.and_then(|me| state.and_then(|state| state.member(me)));
    let record = me.and_then(|me| state.and_then(|state| state.record(me)));
    let crl = state.and_then(TrustState::crl).map(|verified| {
        let obj = verified.object();
        json!({
            "number": obj.crl_number().get(),
            "entries": obj.entries().len(),
            "issued_at": obj.issued_at().as_secs(),
            "next_update": obj.next_update().as_secs(),
            "stale": obj.is_stale(view.now),
        })
    });
    let mut doc = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "node": node_json(view, me, roster, member, record),
        "roster": roster.map(|roster| roster_json(roster, state, view.roster_from)),
        "record": record.map(|record| record_json(record.object(), view.now)),
        "crl": crl,
        "cache": cache(view.cache, view.cache_file, view.cache_error),
        "enrolment": view.enrolment.map(|enrolment| enrolment_json(&enrolment)),
        "bootstrap": view.bootstrap.map(|(plan, key)| bootstrap_json(&plan, key)),
        "coordinator": coordinator(&view.coordinator),
        "netmap": {
            "built": view.netmap.is_some(),
            "error": view.netmap_error.map(|error| chain(error).to_string()),
            "next_expiry": view.next_expiry.map(WallTime::as_secs),
            "peers": netmap_peers(view),
        },
        "apply_error": view.apply_error,
        "forwarding": forwarding(view),
        "exit": exit(view),
        "devices": devices(view),
        "spokes": spokes(view),
        "prepared": prepared(view),
        "refused": view.refused,
        "refused_from": {
            "admin": view.refused_from.admin,
            "coordinator": view.refused_from.coordinator,
            "peers": view.refused_from.peers,
            "cache": view.cache_refused,
        },
        "gossip": gossip(view),
        "paths": paths(view),
        "freshness": freshness_json(view),
        "dns": dns(&view.dns),
        "upgrade_required": state.map(|state| {
            state
                .upgrade_required()
                .map(|alarm| format!("{alarm:?}"))
                .collect::<Vec<_>>()
        }),
        "tunnel": tunnel_json(view),
        "defense": defense_json(&view.defense),
        "metrics": view.metrics.to_json(),
        "now": view.now.as_secs(),
    });
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(String::from("spv"), spv_json(view));
    }
    if let (Some(obj), Some(edge)) = (doc.as_object_mut(), view.edge.as_ref()) {
        obj.insert(String::from("edge"), edge.clone());
    }
    doc
}

/// Renders the `"spv"` section: the active policy, this node's honest key custody, verified peer
/// postures and the newest rejections.
fn spv_json(view: &View<'_>) -> Value {
    let policy = &view.tunnel.posture_policy;
    let local = hopak_keystore::detect_local_security_posture(1);
    let allowed_rots = policy
        .allowed_rots
        .as_ref()
        .map(|rots| rots.iter().map(|rot| rot.as_str()).collect::<Vec<_>>());
    let peers: Vec<Value> = view
        .posture
        .peers
        .iter()
        .map(|p| {
            json!({
                "peer": p.peer,
                "rot": p.rot,
                "os": p.os,
                "attestation": p.attestation,
                "epoch": p.epoch,
                "roles": p.roles,
            })
        })
        .collect();
    let rejections: Vec<Value> = view
        .posture
        .rejections
        .iter()
        .map(|r| {
            json!({
                "peer": r.peer,
                "violation": r.violation,
                "rot": r.rot,
                "os": r.os,
                "at": r.at,
            })
        })
        .collect();
    json!({
        "cert_mode": view.tunnel.cert_mode.as_str(),
        "three_tier": view.tunnel.cert_mode == hopak_core::CertMode::OwnerCa,
        "policy": {
            "require_posture_claims": policy.require_posture_claims,
            "require_hardware_rot": policy.require_hardware_rot,
            "require_attestation": policy.require_hardware_attestation,
            "allowed_rots": allowed_rots,
            "min_os": hopak_proto::format_min_os_specs(&policy.min_os_versions),
        },
        "local": {
            "os": local.os.to_claim_value(),
            "rot": local.rot.as_str(),
            "attestation": local.attestation.as_str(),
            "host_tpm": hopak_keystore::detect_host_tpm_capability(),
        },
        "peers": peers,
        "rejections": rejections,
    })
}

fn node_json(
    view: &View<'_>,
    me: Option<NodeId>,
    roster: Option<&hopak_proto::Roster>,
    member: Option<&hopak_proto::Member>,
    record: Option<&Verified<hopak_proto::NodeRecord>>,
) -> Value {
    let key_issued_at = view
        .mesh_key_issued_at
        .or_else(|| record.and_then(|r| r.object().key_issued_at()));
    let key_rotation_due_at =
        key_issued_at.map(|t| WallTime::from(t.as_secs().saturating_add(KEY_ROTATION_SECS)));
    let key_expires_at =
        key_issued_at.map(|t| WallTime::from(t.as_secs().saturating_add(KEY_MAX_LIFETIME_SECS)));
    let key_lifecycle = match key_issued_at {
        None => "current",
        Some(issued) => match view.now.secs_since(issued) {
            Some(age) if age >= KEY_MAX_LIFETIME_SECS => "expired",
            Some(age) if age >= KEY_ROTATION_SECS => "rotation_due",
            _ => "current",
        },
    };
    json!({
        "initialised": view.me.is_some(),
        "mesh_id": view.me.map(|(mesh, _)| hex(mesh.as_bytes())),
        "node_id": me.map(u16::from),
        "name": member.map(|member| member.name().to_string()),
        "roles": member.map(|member| member.roles().to_string()),
        "roles_bits": member.map(|member| member.roles().bits()),
        "tags": member.map(|member| member.tags().iter().map(ToString::to_string).collect::<Vec<_>>()),
        "static_endpoints": member.map(|member| {
            member
                .static_endpoints()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        }),
        "allowed_exits": member.map(|member| member_allowed_exit_names(roster, member.allowed_exits())),
        "identity": view.keys.identity.public_key().to_string(),
        "mesh_key": view.keys.mesh.public_key().to_string(),
        "mesh_key_issued_at": key_issued_at.map(WallTime::as_secs),
        "mesh_key_rotation_due_at": key_rotation_due_at.map(WallTime::as_secs),
        "mesh_key_expires_at": key_expires_at.map(WallTime::as_secs),
        "mesh_key_lifecycle": key_lifecycle,
        "next_mesh_key": view.next_mesh_key.map(|k| k.to_string()),
        "gateway_key": view.keys.gateway.public_key().to_string(),
        "wg_port": view.ports.wg,
        "gw_port": view.ports.gw,
        "quic_port": view.ports.quic,
        "gw_quic_port": view.ports.gw_quic,
        "mesh_port": view.ports.mesh_port(view.tunnel.backend),
        "gateway_port": view.ports.gateway_port(view.tunnel.gw_backend),
        "spoke_endpoint": member.and_then(|member| member.spoke_endpoint()).map(ToString::to_string),
    })
}

fn roster_json(
    roster: &hopak_proto::Roster,
    state: Option<&TrustState>,
    roster_from: Option<RosterFrom>,
) -> Value {
    json!({
        "serial": roster.serial().get(),
        "hash": state.and_then(TrustState::hash).map(|hash| hex(hash.as_bytes())),
        "issued_at": roster.issued_at().as_secs(),
        "writer": roster.writer(),
        "mesh4": roster.params().mesh4().to_string(),
        "mtu": roster.params().mtu(),
        "members": roster.members().len(),
        "member_entries": roster
            .members()
            .iter()
            .map(|member| {
                let rec = state
                    .and_then(|s| s.record(member.node_id()))
                    .map(hopak_trust::Verified::object);
                json!({
                    "node_id": u16::from(member.node_id()),
                    "name": member.name().to_string(),
                    "roles": member.roles().to_string(),
                    "tags": member.tags().iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "static_endpoints": member
                        .static_endpoints()
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                    "spoke_endpoint": member.spoke_endpoint().map(ToString::to_string),
                    "allowed_exits": member_allowed_exit_names(Some(roster), member.allowed_exits()),
                    "has_gateway_record": rec.is_some_and(|r| r.gateway().is_some()),
                    "has_gw_quic_spki": rec.is_some_and(|r| r.gw_quic_spki_commit().is_some()),
                })
            })
            .collect::<Vec<_>>(),
        "spokes": roster.spokes().len(),
        "equivocation": state.and_then(TrustState::equivocation).map(|alarm| format!("{alarm:?}")),
        "from": roster_from.map(|from| json!({
            "source": from.origin.source(),
            "node_id": from.origin.node().map(u16::from),
            "via": from.origin.via(),
            "at": from.at.map(WallTime::as_secs),
        })),
    })
}

fn record_json(record: &hopak_proto::NodeRecord, now: WallTime) -> Value {
    json!({
        "seq": record.seq().get(),
        "issued_at": record.issued_at().as_secs(),
        "not_after": record.not_after().as_secs(),
        "key_issued_at": record.key_issued_at().map(WallTime::as_secs),
        "key_lifecycle": match record.key_lifecycle(now) {
            KeyLifecycle::Current => "current",
            KeyLifecycle::RotationDue => "rotation_due",
            KeyLifecycle::Expired => "expired",
        },
    })
}

fn tunnel_json(view: &View<'_>) -> Value {
    let local_posture = hopak_keystore::detect_local_security_posture(1);
    json!({
        "backend": view.tunnel.backend.as_str(),
        "gw_backend": view.tunnel.gw_backend.as_str(),
        "protocols": view.tunnel.protocols.as_str(),
        "compiled_backends": compiled_backends().as_str(),
        "wg_port": view.ports.wg,
        "gw_port": view.ports.gw,
        "quic_port": view.ports.quic,
        "gw_quic_port": view.ports.gw_quic,
        "cert_mode": view.tunnel.cert_mode.as_str(),
        "pq_kem": view.tunnel.pq_kem.as_str(),
        "pq_sig": view.tunnel.pq_sig.as_str(),
        "congestion": view.tunnel.congestion.as_str(),
        "owner_ca_configured": view.tunnel.owner_ca_configured(),
        "ca_trust": view.tunnel.ca_trust.mode_name(),
        "custom_roots_enabled": view.tunnel.ca_trust.uses_custom_roots(),
        "spv_require_hardware_rot": view.tunnel.posture_policy.require_hardware_rot,
        "spv_require_attestation": view.tunnel.posture_policy.require_hardware_attestation,
        "spv_min_os": hopak_proto::format_min_os_specs(&view.tunnel.posture_policy.min_os_versions),
        "local_posture": {
            "os": local_posture.os.to_claim_value(),
            "rot": local_posture.rot.as_str(),
            "attestation": local_posture.attestation.as_str(),
        },
        "tcp_fallback": view.tunnel.tcp_fallback.as_str(),
        "tcp_fallback_port": view.tunnel.tcp_fallback_port,
        "tcp_fallback_sni": view.tunnel.tcp_fallback_sni,
        "tcp_fallback_listen_addr": view.tcp_fallback.as_ref().and_then(|t| t.listen_addr.as_deref()),
        "tcp_fallback_active_peers": view.tcp_fallback.as_ref().map(|t| t.active_peers).unwrap_or(0),
        "tcp_fallback_failover_switches": view.tcp_fallback.as_ref().map(|t| t.failover_switches).unwrap_or(0),
        "tcp_fallback_udp_recoveries": view.tcp_fallback.as_ref().map(|t| t.udp_recoveries).unwrap_or(0),
        "tcp_fallback_decoy_responses": view.tcp_fallback.as_ref().map(|t| t.decoy_responses).unwrap_or(0),
        "tcp_fallback_rejected_upgrades": view.tcp_fallback.as_ref().map(|t| t.rejected_upgrades).unwrap_or(0),
    })
}

/// Renders the aggregate `"defense"` section shared by `status --json` and `DefenseStatusReply`.
///
/// Strictly contains aggregate counts, modes, and port lists — never raw banned IP addresses
/// (`designs/udp-port-defense-firewall.md` §3.3).
pub(crate) fn defense_json(view: &DefenseView) -> Value {
    let m = &view.metrics;
    let total_drops = m.drops.total();
    json!({
        "mode": view.mode.as_str(),
        "notrack": view.notrack.as_str(),
        "notrack_effective": view.notrack_effective,
        "nflog_active": view.nflog_active,
        "allow_lan": view.allow_lan,
        "active_bans": m.active_bans_total(),
        "active_bans_v4": m.active_bans_v4,
        "active_bans_v6": m.active_bans_v6,
        "active_bans_v6_net": m.active_bans_v6_net,
        "flood_ports": view.flood_ports,
        "tracked_sources": m.tracked_sources,
        "known_peer_endpoints": view.known_peer_endpoints,
        "known_peer_ips": view.known_peer_ips,
        "total_drops": total_drops,
        "dropped_total": total_drops,
        "bans_issued": m.bans_issued,
        "bans_evicted": m.bans_evicted,
        "bans_expired": m.bans_expired,
        "telemetry_dropped": m.telemetry_dropped,
        "fast_drop_total": m.drops.fast_drop,
        "drops_by_stage": {
            "ban_v4": m.drops.ban_v4,
            "ban_v6": m.drops.ban_v6,
            "ban_v6_net": m.drops.ban_v6_net,
            "autoban_v4": m.drops.autoban_v4,
            "autoban_v6": m.drops.autoban_v6,
            "autoban_v6_net": m.drops.autoban_v6_net,
            "soft_cap": m.drops.soft_cap,
            "flood_cap": m.drops.flood_cap,
            "fast_drop": m.drops.fast_drop,
        },
        "rejects_by_reason": {
            "size": m.rejects.size,
            "bad_tag": m.rejects.bad_tag,
            "replay": m.rejects.replay,
            "malformed_initial": m.rejects.malformed_initial,
            "unknown_peer": m.rejects.unknown_peer,
            "kernel_autoban": m.rejects.kernel_autoban,
            "kernel_global_cap": m.rejects.kernel_global_cap,
        },
        "flood_port_roles": {
            "mesh_wg": u8::from(m.flood_roles.is_armed(DefensePortRole::MeshWg)),
            "gw_wg": u8::from(m.flood_roles.is_armed(DefensePortRole::GwWg)),
            "mesh_quic": u8::from(m.flood_roles.is_armed(DefensePortRole::MeshQuic)),
            "gw_quic": u8::from(m.flood_roles.is_armed(DefensePortRole::GwQuic)),
        },
    })
}

/// The gossip and peer sync (decision-log row 131), a contract with the command line's check of ISSUES #53
/// and with the rigs: the in-band socket and the sync listener with where they are bound or why not, and for
/// each member peer with full access its session, the last `Head` either way and the sync sessions, with
/// the times of this run.
fn gossip(view: &View<'_>) -> Value {
    let gossip = &view.gossip;
    let name = |node| member_name(view, node);
    let peers: Vec<Value> = gossip
        .peers
        .iter()
        .map(|peer| {
            let log = peer.log;
            let sent = log.and_then(|log| log.head_sent);
            let received = log.and_then(|log| log.head_received);
            let last = log.and_then(|log| log.last_sync.as_ref());
            json!({
                "node_id": u16::from(peer.node),
                "name": name(peer.node),
                "live": peer.live,
                "head_sent_at": sent.map(|(at, _)| at.as_secs()),
                "head_sent_serial": sent.map(|(_, serial)| serial.get()),
                "head_received_at": received.map(|(at, _, _)| at.as_secs()),
                "serial": received.map(|(_, serial, _)| serial.get()),
                "hash": received.map(|(_, _, hash)| hex(hash.as_bytes())),
                "claim": peer.claim.map(Serial::get),
                "syncing": peer.syncing,
                "sync_failures": peer.failures,
                "syncs_out": log.map(|log| log.syncs_out).unwrap_or(0),
                "syncs_in": log.map(|log| log.syncs_in).unwrap_or(0),
                "last_sync_at": last.map(|last| last.at.as_secs()),
                "last_sync_dir": last.map(|last| last.dir),
                "last_sync_rosters": last.map(|last| last.rosters),
                "last_sync_records": last.map(|last| last.records),
                "last_sync_refused": last.map(|last| last.refused),
                "last_sync_error": last.and_then(|last| last.error.as_deref()),
            })
        })
        .collect();
    let counters = gossip.counters;
    json!({
        "in_band": {
            "address": gossip.in_band.map(|at| at.to_string()),
            "error": gossip.in_band_error,
            "holder": gossip.in_band_holder,
        },
        "sync": {
            "address": gossip.sync.map(|at| at.to_string()),
            "error": gossip.sync_error,
            "holder": gossip.sync_holder,
            "sessions_in": gossip.sessions_in,
            "sessions_out": gossip.sessions_out,
        },
        "since": gossip.since.map(WallTime::as_secs),
        "peers": peers,
        "counters": {
            "datagrams_in": counters.datagrams_in,
            "ignored": counters.ignored,
            "rejected": counters.rejected,
            "unhandled": counters.unhandled,
            "path_in": counters.path_in,
            "heads_sent": counters.heads_sent,
            "path_sent": counters.path_sent,
            "send_errors": counters.send_errors,
            "streams_refused": counters.streams_refused,
        },
    })
}

/// Mesh DNS (DESIGN.md section 7.4, decision-log rows 145 to 148), a contract with `doctor`, `status` and
/// the rigs: the suffix and how many names the roster gives, where the responder answers or why not, what
/// systemd-resolved was told, and the counts of this run. `resolver.state` is `set`, `failed`, `absent` (no
/// systemd-resolved on this host), `off` (the responder is not bound) or `unmanaged` (the agent runs no
/// `resolvectl`).
fn dns(view: &DnsView<'_>) -> Value {
    let faults: Vec<Value> = view
        .faults
        .iter()
        .map(|fault| {
            json!({
                "address": fault.at.to_string(),
                "error": fault.error,
                "holder": fault.holder,
            })
        })
        .collect();
    let (state, link, error, since) = match &view.resolver {
        ResolverView::Unmanaged => ("unmanaged", None, None, None),
        ResolverView::Off => ("off", None, None, None),
        ResolverView::Absent => ("absent", None, None, None),
        ResolverView::Set { link, at } => ("set", Some(*link), None, Some(at.as_secs())),
        ResolverView::Failed { link, error, at } => ("failed", Some(*link), Some(*error), Some(at.as_secs())),
    };
    let counters = view.counters;
    json!({
        "suffix": view.zone.map(|zone| zone.suffix().to_string()),
        "names": view.zone.map(Zone::len),
        "listen": view.listen.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "bind_errors": faults,
        "resolver": {
            "state": state,
            "link": DeviceId::Mesh.interface(),
            "servers": link.map(|link| link.servers.iter().copied().map(server_arg).collect::<Vec<_>>()),
            "domains": link.map(|link| link.domains.clone()),
            "error": error,
            "since": since,
        },
        "counters": {
            "queries": counters.queries,
            "records": counters.records,
            "no_data": counters.no_data,
            "nxdomain": counters.nxdomain,
            "refused": counters.refused,
            "malformed": counters.malformed,
            "dropped": counters.dropped,
            "send_errors": counters.send_errors,
        },
    })
}

/// A newcomer's join (DESIGN.md section 3.4, decision-log row 106): what `hopak join` waits on. The
/// fields are a contract with the command line. The fingerprint is the enrolment fingerprint, 26 base32
/// characters in groups of four; nothing secret is shown, and `seed_held` says only whether the agent holds
/// the invite's keys.
fn enrolment_json(enrolment: &EnrolmentView<'_>) -> Value {
    json!({
        "state": enrolment.state,
        "node_id": u16::from(enrolment.node),
        "coordinator": u16::from(enrolment.coordinator),
        "not_after": enrolment.not_after.as_secs(),
        "fingerprint": enrolment.fingerprint.to_string(),
        "key_in_use": enrolment.key_in_use,
        "seed_held": enrolment.seed_held,
        "last_error": enrolment.last_error,
        "since": enrolment.since.as_secs(),
    })
}

/// The bootstrap tunnel a newcomer's `hpk0` is brought to, as the signed state and the token make it: the
/// key in use, the node's address, and the coordinator host's peer with its key, allowed address, first
/// endpoint and keepalive. An agent without devices shows what it would configure.
fn bootstrap_json(plan: &Bootstrap, key: KeyInUse) -> Value {
    json!({
        "device": DeviceId::Mesh.interface(),
        "key_in_use": key.as_str(),
        "address": plan.address.to_string(),
        "mtu": plan.mtu,
        "peer": {
            "key": plan.peer.key.to_string(),
            "allowed_ips": [plan.peer.allowed.to_string()],
            "endpoint": plan.peer.endpoint.map(|endpoint| endpoint.to_string()),
            "keepalive_s": plan.peer.keepalive_s,
        },
        "route": plan.route().to_string(),
    })
}

/// The coordinator part of the status.
fn coordinator(coord: &CoordView<'_>) -> Value {
    json!({
        "transport": coord.transport,
        "address": coord.address,
        "node_id": coord.host.map(u16::from),
        "socket": coord.socket.display().to_string(),
        "connected": coord.connected_at.is_some(),
        "connected_at": coord.connected_at.map(WallTime::as_secs),
        "roster_serial": coord.roster_serial,
        "heads_at": coord.heads_at.map(WallTime::as_secs),
        "server_time": coord.server_time.map(WallTime::as_secs),
        "reason": coord.reason,
        "last_error": coord.error,
        "last_notice": coord.notice,
        "listener": coord.listener,
    })
}

/// The peers of the netmap applied last, by device, as the signed state makes them: key, node, allowed
/// addresses and the endpoint a peer is created with. It needs no device, so an agent without devices (a
/// test's, the simulator's) shows what it would configure.
fn netmap_peers(view: &View<'_>) -> Value {
    let Some(netmap) = view.netmap else {
        return Value::Array(Vec::new());
    };
    let devices = [netmap.mesh()].into_iter().chain(netmap.gateway());
    let peers = devices.flat_map(|device| {
        device.peers().iter().map(move |peer| {
            let (kind, name) = match peer.kind() {
                PeerKind::Member(_) => ("member", member_name(view, peer.node())),
                PeerKind::Spoke(_) => ("spoke", spoke_name(view, peer.node())),
                PeerKind::Invite => ("invite", invite_name(view, peer.node())),
            };
            let member = matches!(peer.kind(), PeerKind::Member(_))
                .then(|| view.state.and_then(|state| state.member(peer.node())))
                .flatten();
            let roster = view.state.and_then(TrustState::roster).map(Verified::object);
            let roles = member.map(|m| m.roles().to_string());
            let tags = member.map(|m| m.tags().iter().map(ToString::to_string).collect::<Vec<_>>());
            let static_endpoints = member.map(|m| {
                m.static_endpoints()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            });
            let spoke_endpoint = member.and_then(|m| m.spoke_endpoint()).map(ToString::to_string);
            let allowed_exits = member.map(|m| member_allowed_exit_names(roster, m.allowed_exits()));
            let allowed: Vec<String> = peer.allowed_ips().iter().map(ToString::to_string).collect();
            let path = view.paths.state(peer.node());
            json!({
                "device": device.id().interface(),
                "key": peer.key().to_string(),
                "node_id": u16::from(peer.node()),
                "name": name,
                "kind": kind,
                "roles": roles,
                "tags": tags,
                "static_endpoints": static_endpoints,
                "spoke_endpoint": spoke_endpoint,
                "allowed_exits": allowed_exits,
                "allowed_ips": allowed,
                "first_endpoint": first_endpoint(peer).map(|endpoint| endpoint.to_string()),
                "path": path.map(path_state_label),
                "path_detail": path.map(path_state_detail),
                "relay": path.and_then(path_state_relay).map(u16::from),
            })
        })
    });
    Value::Array(peers.collect())
}

/// The forwarding flags (DESIGN.md sections 6.7 and 9.2), a contract with `hopak doctor`: `wanted`, the
/// flags the roles of the netmap need on, by sysctl key, which an agent without devices shows too; `kept`,
/// the flags the host adapter keeps for the roles of this run, on while a table of the agent's is in force
/// and off while none is; `refused`, the IPv6 flag the kernel lacks, while the agent writes none; `faults`,
/// each flag it could not bring to its value at its last try, with the cause; `resets`, how often it found
/// one reset behind it since start, and `last_reset_at` when it last did.
fn forwarding(view: &View<'_>) -> Value {
    let keys = |flags: &[ForwardFlag]| -> Vec<String> { flags.iter().map(ToString::to_string).collect() };
    let wanted = view.netmap.map(ForwardFlag::wanted_by).unwrap_or_default();
    let host = view.forwarding.host;
    json!({
        "wanted": keys(&wanted),
        "kept": host.map(|host| keys(&host.kept().collect::<Vec<_>>())),
        "refused": host.and_then(Forwarding::refused).map(|flag| flag.to_string()),
        "faults": host.map_or_else(Vec::new, |host| {
            host.faults().map(|fault| chain(fault).to_string()).collect()
        }),
        "resets": host.map(Forwarding::resets).unwrap_or(0),
        "last_reset_at": view.forwarding.last_reset_at.map(WallTime::as_secs),
    })
}

/// The internet exit (DESIGN.md section 9.2, decision-log row 138), a contract with `hopak status` and
/// `doctor`:
///
/// - `spokes`: the exit spokes of the netmap, the installed spokes of this gateway with the grant, in node
///   order, with their app addresses (`v4`, `v6`); `[]` on every other node, and an agent without devices
///   shows them too.
/// - While there is one: `uplinks`, the interfaces whose IPv4 forwarding flag the exit wants, `[]` without
///   an IPv4 default route and null while no read has succeeded or nothing can be read; `uplinks_from`,
///   `read` (the host adapter's reading of the default route) or `given` (a test's); `uplinks_error`, why
///   the last read failed, with the names of the one before. Without an exit spoke all three are null:
///   nothing is read.
/// - `flags`, null for an agent without devices: the uplinks whose flag the agent owns (`owned`) and found on
///   and leaves alone (`found_on`), what it could not read or write (`faults`), how often it found an owned
///   flag reset behind it since start (`resets`), and whether table `inet hopak-exit` is loaded
///   (`exit_table`).
///
/// `forwarding` keeps its lists: the uplink flags are only here.
fn exit(view: &View<'_>) -> Value {
    let exits = view.netmap.map(Netmap::exits).unwrap_or_default();
    let spokes: Vec<Value> = exits
        .iter()
        .map(|spoke| {
            json!({
                "node_id": u16::from(spoke.node()),
                "name": spoke_name(view, spoke.node()),
                "v4": spoke.v4().to_string(),
                "v6": spoke.v6().to_string(),
            })
        })
        .collect();
    let names = |names: &[IfName]| -> Vec<String> { names.iter().map(ToString::to_string).collect() };
    let scan = view.exit.uplinks;
    json!({
        "spokes": spokes,
        "uplinks": scan.and_then(|scan| scan.names.as_deref()).map(names),
        "uplinks_from": scan.map(|scan| scan.from.as_str()),
        "uplinks_error": scan.and_then(|scan| scan.error.as_deref()),
        "flags": view.exit.host.map(|host| json!({
            "owned": names(&host.owned().collect::<Vec<_>>()),
            "found_on": names(&host.found_on().collect::<Vec<_>>()),
            "faults": host.faults().map(|fault| chain(fault).to_string()).collect::<Vec<_>>(),
            "resets": host.resets(),
            "exit_table": host.exit_table_loaded(),
        })),
    })
}

/// The cache: whether a generation exists, which file holds it and the serial in it, how it stood at start,
/// and why the last write failed, if it did.
fn cache(status: &CacheStatus, file: Option<CacheFile>, write_error: Option<&str>) -> Value {
    let (at_start, detail) = match status {
        CacheStatus::Absent => ("none", None),
        CacheStatus::Restored {
            from: Generation::Newest,
            refused,
            ..
        } => (
            "restored",
            (*refused > 0).then(|| format!("{refused} stored objects did not verify")),
        ),
        CacheStatus::Restored {
            from: Generation::Previous,
            newest_error,
            ..
        } => ("restored from the previous generation", newest_error.clone()),
        CacheStatus::Unreadable { text } => ("unreadable: accepting nothing", Some(text.clone())),
    };
    let written = file.and_then(|file| file.written_at);
    json!({
        "state": if written.is_some() { "written" } else { at_start },
        "at_start": at_start,
        "detail": detail,
        "generation": file.map(|file| file.generation.file_name()),
        "serial": file.and_then(|file| file.serial).map(Serial::get),
        "written_at": written.map(WallTime::as_secs),
        "previous_kept": file.and_then(|file| file.previous_kept),
        "write_error": write_error,
    })
}

/// The peers of each device: from the netmap, what they stand for; from the snapshot, how they are.
fn devices(view: &View<'_>) -> Value {
    let Some(snapshots) = view.snapshots else {
        return Value::Null;
    };
    let devices: Vec<Value> = snapshots
        .iter()
        .map(|(device, live)| {
            let netmap_device = view.netmap.and_then(|netmap| netmap.device(*device));
            match live {
                Err(error) => json!({ "device": device.interface(), "error": chain(error).to_string() }),
                Ok(live) => {
                    let peers: Vec<Value> = live
                        .iter()
                        .map(|stats| {
                            let peer = netmap_device.and_then(|dev| dev.peer(&stats.key));
                            let node = peer.map(Peer::node);
                            let (kind, name) = match peer.map(Peer::kind) {
                                Some(PeerKind::Member(_)) => {
                                    ("member", node.and_then(|node| member_name(view, node)))
                                }
                                Some(PeerKind::Spoke(_)) => {
                                    ("spoke", node.and_then(|node| spoke_name(view, node)))
                                }
                                Some(PeerKind::Invite) => {
                                    ("invite", node.and_then(|node| invite_name(view, node)))
                                }
                                None => ("unknown", None),
                            };
                            let path = node.and_then(|node| view.paths.state(node));
                            json!({
                                "key": stats.key.to_string(),
                                "node_id": node.map(u16::from),
                                "name": name,
                                "kind": kind,
                                "endpoint": stats.endpoint.map(|endpoint| endpoint.to_string()),
                                "handshake_age_s": stats.handshake_age.map(|age| age.as_secs()),
                                "rx_bytes": stats.rx_bytes,
                                "tx_bytes": stats.tx_bytes,
                                // What a spoke sends crosses the gateway in the clear (section 9.5).
                                "gateway_visible": matches!(peer.map(Peer::kind), Some(PeerKind::Spoke(_))),
                                "path": path.map(path_state_label),
                                "path_detail": path.map(path_state_detail),
                                "relay": path.and_then(path_state_relay).map(u16::from),
                            })
                        })
                        .collect();
                    json!({ "device": device.interface(), "peers": peers })
                }
            }
        })
        .collect();
    Value::Array(devices)
}

fn member_name(view: &View<'_>, node: NodeId) -> Option<String> {
    view.state?.member(node).map(|member| member.name().to_string())
}

/// Resolves authorized exit node IDs to member names using the verified roster when available.
fn member_allowed_exit_names(roster: Option<&hopak_proto::Roster>, ids: &[NodeId]) -> Vec<String> {
    ids.iter()
        .map(|&exit_id| {
            roster
                .and_then(|r| r.members().iter().find(|cand| cand.node_id() == exit_id))
                .map_or_else(
                    || format!("node:{}", u16::from(exit_id)),
                    |cand| cand.name().to_string(),
                )
        })
        .collect()
}

/// The name of an open invite, which its peer carries while the newcomer enrols.
fn invite_name(view: &View<'_>, node: NodeId) -> Option<String> {
    view.state?.invite(node).map(|invite| invite.name().to_string())
}

fn spoke_name(view: &View<'_>, node: NodeId) -> Option<String> {
    view.state?.spoke(node).map(|spoke| spoke.name().to_string())
}

/// Every spoke of the roster, with its gateway's id and name, its expiry, whether this gateway holds its key
/// and whether it has the internet exit (`exit`, DESIGN.md section 9.2, row 138): the roster's grant, which
/// only its gateway acts on.
fn spokes(view: &View<'_>) -> Value {
    let Some(state) = view.state else {
        return Value::Array(Vec::new());
    };
    let me = view.me.map(|(_, node)| node);
    let gateway_peers = view.netmap.and_then(Netmap::gateway);
    let spokes: Vec<Value> = state
        .spokes()
        .map(|spoke| {
            let node = spoke.node_id();
            let standing = state.spoke_standing(node, view.now);
            let not_after = spoke.not_after().map(WallTime::as_secs);
            let days_left = spoke
                .not_after()
                .and_then(|not_after| not_after.secs_since(view.now))
                .map(|secs| secs / DAY);
            json!({
                "node_id": u16::from(node),
                "name": spoke.name().to_string(),
                "gateway": u16::from(spoke.gateway()),
                "gateway_name": member_name(view, spoke.gateway()),
                "key": spoke.wg_key().to_string(),
                "not_after": not_after,
                "days_left": days_left,
                "expiry_soon": days_left.is_some_and(|days| days < EXPIRY_WARNING_DAYS),
                "never_expires": not_after.is_none(),
                "renewals": spoke.renewals(),
                "standing": match standing {
                    Some(SpokeStanding::Active { .. }) => "active",
                    Some(SpokeStanding::Lapsed { .. }) => "lapsed",
                    Some(SpokeStanding::Revoked) => "revoked",
                    None => "withheld",
                },
                "psk_held": me == Some(spoke.gateway()) && view.psks.contains_key(&node),
                "quic_spki_pinned": spoke.quic_spki_commit().is_some(),
                "installed": gateway_peers.is_some_and(|device| device.peer_of(node).is_some()),
                "exit": spoke.exit(),
            })
        })
        .collect();
    Value::Array(spokes)
}

/// The devices prepared on this gateway (DESIGN.md section 9.1, shape 2; decision-log row 161): each with
/// its name, its public key, when it was prepared, `waiting`, `installed` or `gone`, and the seconds until
/// it expires while it waits. No preshared key.
fn prepared(view: &View<'_>) -> Value {
    let prepared: Vec<Value> = view
        .prepared
        .iter()
        .map(|device| {
            json!({
                "name": device.name.to_string(),
                "key": device.key.to_string(),
                "prepared_at": device.at.as_secs(),
                "state": device.state,
                "expires_in_s": device.expires_in_s,
            })
        })
        .collect();
    Value::Array(prepared)
}

/// Per-peer path states and own candidates from `PathManager` (DESIGN.md section 6.6, ISSUES #97).
fn paths(view: &View<'_>) -> Value {
    let peers: Vec<Value> = view
        .paths
        .peers
        .iter()
        .map(|peer| {
            json!({
                "node_id": u16::from(peer.node),
                "name": member_name(view, peer.node),
                "state": path_state_label(peer.state),
                "detail": path_state_detail(peer.state),
                "relay": path_state_relay(peer.state).map(u16::from),
                "round": path_state_round(peer.state),
            })
        })
        .collect();
    let candidates: Vec<Value> = view
        .paths
        .candidates
        .iter()
        .map(|cand| {
            json!({
                "class": format!("{:?}", cand.class),
                "addr": cand.addr.to_string(),
            })
        })
        .collect();
    json!({
        "epoch": view.paths.epoch,
        "candidates": candidates,
        "peers": peers,
    })
}

/// Roster freshness and local witness status (DESIGN.md section 10.3).
fn freshness_json(view: &View<'_>) -> Value {
    let Some(state) = view.state else {
        return Value::Null;
    };
    let Some(fresh) = state.freshness(view.now) else {
        return Value::Null;
    };
    let me = view.me.map(|(_, node)| node);
    let is_witness = me.is_some_and(|me| freshness::is_witness(state, me));
    let own_statement_at = me
        .and_then(|me| freshness::own_statement(state, me))
        .map(|stmt| stmt.object().time().as_secs());
    json!({
        "state": freshness::verdict_state(fresh.verdict),
        "verdict": freshness::verdict_detail(fresh.verdict),
        "stale": fresh.verdict != FreshnessVerdict::Fresh,
        "cut_down": fresh.verdict == FreshnessVerdict::CutDown,
        "mode": freshness::mode_label(fresh.mode),
        "as_of": fresh.as_of.as_secs(),
        "fresh_until": fresh.fresh_until.map(WallTime::as_secs),
        "witnesses": fresh.witnesses,
        "quorum": fresh.quorum,
        "is_witness": is_witness,
        "own_statement_at": own_statement_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reading of the uplinks that fails keeps the names of the last one that succeeded, with the error,
    /// for as long as the readings fail; before the first, and after names a caller gave, there are none
    /// (DESIGN.md section 9.2, decision-log row 138).
    #[test]
    fn a_failed_reading_of_the_uplinks_keeps_the_names_the_last_one_found() {
        let eth0 = vec![IfName::new("eth0").unwrap()];
        let read = UplinkScan::read(eth0.clone());
        let failed = UplinkScan::failed(Some(&read), "netlink".to_owned());
        assert_eq!(failed.names.as_ref(), Some(&eth0));
        assert_eq!(
            (failed.from, failed.error.as_deref()),
            (UplinksFrom::Read, Some("netlink"))
        );
        let again = UplinkScan::failed(Some(&failed), "netlink again".to_owned());
        assert_eq!(again.names.as_ref(), Some(&eth0));
        assert_eq!(again.error.as_deref(), Some("netlink again"));
        assert_eq!(UplinkScan::failed(None, "netlink".to_owned()).names, None);
        let given = UplinkScan::given(eth0);
        assert_eq!(UplinkScan::failed(Some(&given), "netlink".to_owned()).names, None);
        assert_eq!(
            UplinkScan::read(Vec::new()).names,
            Some(Vec::new()),
            "no default route"
        );
    }

    /// The stamp of `last_reset_at`: the time of the look whose count rose, kept until the count rises
    /// again.
    #[test]
    fn a_reset_is_stamped_with_the_time_of_the_look_that_found_it() {
        const T: u64 = 1_800_000_000;
        let mut log = ResetLog::default();
        log.note(0, WallTime::from(T));
        assert_eq!(log.last_at(), None);
        log.note(2, WallTime::from(T + 60));
        assert_eq!(log.last_at(), Some(WallTime::from(T + 60)));
        log.note(2, WallTime::from(T + 120));
        assert_eq!(log.last_at(), Some(WallTime::from(T + 60)), "no new reset");
        log.note(3, WallTime::from(T + 180));
        assert_eq!(log.last_at(), Some(WallTime::from(T + 180)));
    }
}
