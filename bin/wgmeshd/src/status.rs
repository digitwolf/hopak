//! The status document the agent hands the command line (DESIGN.md section 15.5): what `wgmesh status
//! --json` prints, and what `wgmesh status`, `spoke ls` and `doctor` read. It names keys by their public
//! halves and never holds a secret.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};
use wgmesh_core::{DeviceId, Netmap, NetmapError, Peer, PeerKind, PeerStats, WgError};
use wgmesh_proto::{NodeId, Serial, WallTime, chain, wire};
use wgmesh_trust::{Psk, SpokeStanding, TrustState, Verified};

use crate::agent::{CacheFile, CacheStatus};
use crate::cache::Generation;
use crate::record::Ports;
use crate::state::{LocalAnchor, NodeKeys};
use crate::text::hex;

/// A day in seconds.
const DAY: u64 = 86_400;
/// How long before a spoke's expiry `status` and `doctor` start to show the days left (section 9.3).
pub const EXPIRY_WARNING_DAYS: u64 = 30;

/// A fresh snapshot of each device, or why it could not be read: `wgm0`'s, then `wgm-gw0`'s.
pub(crate) type Snapshots = [(DeviceId, Result<Vec<PeerStats>, WgError>); 2];

/// What the status is made of: borrowed from the driver for one rendering.
#[derive(Debug)]
pub(crate) struct View<'a> {
    /// The node's keys; only their public halves are shown.
    pub(crate) keys: &'a NodeKeys,
    /// The ports of the two devices.
    pub(crate) ports: Ports,
    /// The anchor, once `init` ran.
    pub(crate) anchor: Option<LocalAnchor>,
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
    /// The coordinator's socket.
    pub(crate) coord_path: &'a Path,
    /// When the stream to the coordinator was opened, while it is open.
    pub(crate) coord_connected_at: Option<WallTime>,
    /// What the coordinator said it holds.
    pub(crate) coord_heads: Option<&'a wire::Heads>,
    /// When it said so.
    pub(crate) coord_heads_at: Option<WallTime>,
    /// Why the last attempt to reach the coordinator failed.
    pub(crate) coord_error: Option<&'a str>,
    /// The last notice the coordinator sent.
    pub(crate) coord_notice: Option<&'a str>,
    /// Fresh snapshots of the devices, when the agent drives them.
    pub(crate) snapshots: Option<&'a Snapshots>,
    /// Signed objects refused since start.
    pub(crate) refused: u64,
    /// The next time the netmap changes by the clock alone.
    pub(crate) next_expiry: Option<WallTime>,
    /// The wall clock.
    pub(crate) now: WallTime,
}

/// The status document.
pub(crate) fn render(view: &View<'_>) -> Value {
    let state = view.state;
    let roster = state.and_then(TrustState::roster).map(Verified::object);
    let me = view.anchor.map(|anchor| anchor.node);
    let member = me.and_then(|me| state.and_then(|state| state.member(me)));
    let record = me.and_then(|me| state.and_then(|state| state.record(me)));
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "node": {
            "initialised": view.anchor.is_some(),
            "mesh_id": view.anchor.map(|anchor| hex(anchor.mesh.as_bytes())),
            "node_id": me.map(u16::from),
            "name": member.map(|member| member.name().to_string()),
            "roles": member.map(|member| member.roles().to_string()),
            "roles_bits": member.map(|member| member.roles().bits()),
            "identity": view.keys.identity.public_key().to_string(),
            "mesh_key": view.keys.mesh.public_key().to_string(),
            "gateway_key": view.keys.gateway.public_key().to_string(),
            "wg_port": view.ports.wg,
            "gw_port": view.ports.gw,
            "spoke_endpoint": member.and_then(|member| member.spoke_endpoint()).map(ToString::to_string),
        },
        "roster": roster.map(|roster| json!({
            "serial": roster.serial().get(),
            "hash": state.and_then(TrustState::hash).map(|hash| hex(hash.as_bytes())),
            "issued_at": roster.issued_at().as_secs(),
            "writer": roster.writer(),
            "mesh4": roster.params().mesh4().to_string(),
            "mtu": roster.params().mtu(),
            "members": roster.members().len(),
            "spokes": roster.spokes().len(),
            "equivocation": state.and_then(TrustState::equivocation).map(|alarm| format!("{alarm:?}")),
        })),
        "record": record.map(|record| json!({
            "seq": record.object().seq().get(),
            "issued_at": record.object().issued_at().as_secs(),
            "not_after": record.object().not_after().as_secs(),
        })),
        "cache": cache(view.cache, view.cache_file, view.cache_error),
        "coordinator": {
            "socket": view.coord_path.display().to_string(),
            "connected": view.coord_connected_at.is_some(),
            "connected_at": view.coord_connected_at.map(WallTime::as_secs),
            "roster_serial": view.coord_heads.map(|heads| heads.roster_serial),
            "heads_at": view.coord_heads_at.map(WallTime::as_secs),
            "last_error": view.coord_error,
            "last_notice": view.coord_notice,
        },
        "netmap": {
            "built": view.netmap.is_some(),
            "error": view.netmap_error.map(|error| chain(error).to_string()),
            "next_expiry": view.next_expiry.map(WallTime::as_secs),
        },
        "apply_error": view.apply_error,
        "devices": devices(view),
        "spokes": spokes(view),
        "refused": view.refused,
        "upgrade_required": state.map(|state| state.upgrade_required().map(|alarm| format!("{alarm:?}")).collect::<Vec<_>>()),
        "now": view.now.as_secs(),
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
                                Some(PeerKind::Invite) => ("invite", None),
                                None => ("unknown", None),
                            };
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

fn spoke_name(view: &View<'_>, node: NodeId) -> Option<String> {
    view.state?.spoke(node).map(|spoke| spoke.name().to_string())
}

/// Every spoke of the roster, with its expiry and whether this gateway holds its key.
fn spokes(view: &View<'_>) -> Value {
    let Some(state) = view.state else {
        return Value::Array(Vec::new());
    };
    let me = view.anchor.map(|anchor| anchor.node);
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
                "key": spoke.wg_key().to_string(),
                "not_after": not_after,
                "days_left": days_left,
                "expiry_soon": days_left.is_some_and(|days| days < EXPIRY_WARNING_DAYS),
                "never_expires": not_after.is_none(),
                "renewals": spoke.renewals(),
                "standing": match standing {
                    Some(SpokeStanding::Active { .. }) => "active",
                    Some(SpokeStanding::Lapsed { .. }) => "lapsed",
                    None => "withheld",
                },
                "psk_held": me == Some(spoke.gateway()) && view.psks.contains_key(&node),
                "installed": gateway_peers.is_some_and(|device| device.peer_of(node).is_some()),
            })
        })
        .collect();
    Value::Array(spokes)
}
