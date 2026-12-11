//! Version-tolerant status & defense snapshot parsers shared across Web, TUI, iOS, and Android.
//!
//! Untrusted text from the coordinator or peer announcements is escaped via [`sanitize_display_text`]
//! so control characters and terminal/UI escape sequences never reach rendered output.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::graph::MeshGraph;
use crate::ops::AdminCatalog;
use crate::types::{AuthorityCustodyView, AuthorityStatus};

/// Handshake age up to which a peer session is considered fresh (WireGuard `REJECT_AFTER_TIME`: 3 min).
pub const FRESH_HANDSHAKE_SECS: u64 = 180;

/// Maximum length of a sanitized display string to keep UI memory bounded.
const MAX_DISPLAY_CHARS: usize = 512;

/// Escapes control characters from untrusted strings (coordinator notices, peer names, endpoints)
/// while passing ordinary printable Unicode text through without allocation.
pub fn sanitize_display_text(raw: &str) -> Cow<'_, str> {
    let needs_escape = raw.chars().any(char::is_control) || raw.chars().count() > MAX_DISPLAY_CHARS;
    if !needs_escape {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len().min(MAX_DISPLAY_CHARS));
    for (idx, ch) in raw.chars().enumerate() {
        if idx >= MAX_DISPLAY_CHARS {
            out.push('…');
            break;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Enrolment progress view while a node is joining an existing primary hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEnrolment {
    /// Enrolment state (`"enrolling"`, `"pending"`, `"member"`, etc.).
    pub state: String,
    /// Assigned node ID from the invitation token, if present.
    pub node_id: Option<u64>,
    /// Coordinator node ID named in the invitation token, if present.
    pub coordinator: Option<u64>,
    /// 26-character base32 out-of-band fingerprint to confirm on the primary hub.
    pub fingerprint: Option<String>,
    /// Last non-fatal agent error reported during enrolment, if any.
    pub last_error: Option<String>,
}

/// Normalized mesh member (server or sibling hub) from `/api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPeer {
    /// Unique member name in the roster.
    pub name: String,
    /// Assigned mesh node ID, if known.
    pub node_id: Option<u64>,
    /// Mesh IPv4 address (`100.x.y.z`), if derived.
    pub app4: Option<String>,
    /// Mesh IPv6 ULA address, if derived.
    pub app6: Option<String>,
    /// Allowed IP prefixes configured on `hpk0`.
    pub allowed_ips: Vec<String>,
    /// Outer endpoint (`host:port`), if observed or configured.
    pub endpoint: Option<String>,
    /// Current path state (`direct`, `relayed`, etc.).
    pub path: Option<String>,
    /// Detailed path description.
    pub path_detail: Option<String>,
    /// Assigned member roles.
    pub roles: Vec<String>,
    /// Assigned policy tags.
    pub tags: Vec<String>,
    /// WireGuard or QUIC public key identifier, if present.
    pub key: Option<String>,
    /// Seconds since last handshake on `hpk0`.
    pub handshake_age_s: Option<u64>,
    /// Bytes received on `hpk0`.
    pub rx_bytes: Option<u64>,
    /// Bytes transmitted on `hpk0`.
    pub tx_bytes: Option<u64>,
    /// Whether in-band gossip considers this peer live.
    pub gossip_live: Option<bool>,
    /// Latest roster serial announced by this peer over gossip.
    pub head_serial: Option<u64>,
}

/// Normalized phone, tablet, or laptop spoke device from `/api/v1/status`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat JSON wire DTO mirroring hopakd /api/v1/status spoke boolean status flags"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSpoke {
    /// Unique spoke name in the roster.
    pub name: String,
    /// Assigned node ID, if known.
    pub node_id: Option<u64>,
    /// Gateway node ID serving this spoke, if known.
    pub gateway: Option<u64>,
    /// Gateway member name, if known.
    pub gateway_name: Option<String>,
    /// Standing (`active`, `lapsed`, `withheld`, `revoked`).
    pub standing: String,
    /// Mesh IPv4 address.
    pub app4: Option<String>,
    /// Mesh IPv6 ULA address.
    pub app6: Option<String>,
    /// Allowed IPs configured on `hpk-gw0`.
    pub allowed_ips: Vec<String>,
    /// Whether IPv4 internet exit through the gateway is granted.
    pub exit_enabled: bool,
    /// Whole days remaining before expiry, if finite.
    pub days_left: Option<u64>,
    /// Whether expiry is within the renewal warning window.
    pub expiry_soon: bool,
    /// Whether this spoke has no expiry timestamp.
    pub never_expires: bool,
    /// Unix expiry timestamp in seconds.
    pub not_after: Option<u64>,
    /// Renewal count recorded in the roster.
    pub renewals: Option<u64>,
    /// Whether the local gateway holds this spoke's preshared key.
    pub psk_held: bool,
    /// Whether the spoke peer is installed on `hpk-gw0`.
    pub installed: bool,
    /// Public key identifier, if present.
    pub key: Option<String>,
    /// Last observed outer endpoint.
    pub endpoint: Option<String>,
    /// Seconds since last handshake on `hpk-gw0`.
    pub handshake_age_s: Option<u64>,
    /// Bytes received on `hpk-gw0`.
    pub rx_bytes: Option<u64>,
    /// Bytes transmitted on `hpk-gw0`.
    pub tx_bytes: Option<u64>,
}

/// Open member join invitation from `/api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInvite {
    /// Invited member name.
    pub name: String,
    /// Reserved node ID, if reported.
    pub node_id: Option<u64>,
    /// Expiry Unix timestamp, if reported.
    pub not_after: Option<u64>,
}

/// Normalized mesh status snapshot parsed from `/api/v1/status` or `hopakd` local JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSnapshot {
    /// Whether the local hub/node has been initialized into a mesh.
    pub initialised: bool,
    /// Local hub/node name.
    pub hub_name: String,
    /// Local hub node ID, if known.
    pub hub_node_id: Option<u64>,
    /// Local hub mesh IPv4 address.
    pub hub_app4: Option<String>,
    /// Local hub mesh IPv6 ULA address.
    pub hub_app6: Option<String>,
    /// Mesh IPv4 `/24` CIDR prefix, if known.
    pub mesh4: Option<String>,
    /// Local hub roles.
    pub hub_roles: Vec<String>,
    /// Configured spoke gateway endpoint on this hub, if any.
    pub spoke_endpoint: Option<String>,
    /// Verified roster serial number (`0` before initialization).
    pub roster_serial: u64,
    /// Whether the local agent currently has a live coordinator session.
    pub coordinator_connected: bool,
    /// Coordinator node ID, if reported.
    pub coordinator_node_id: Option<u64>,
    /// Active enrolment state while joining a primary hub, if any.
    pub enrolment: Option<AdminEnrolment>,
    /// Mesh member peers (`hpk0`).
    pub peers: Vec<AdminPeer>,
    /// Spoke devices (`hpk-gw0` and other hubs' roster spokes).
    pub spokes: Vec<AdminSpoke>,
    /// Open member join invitations.
    pub invites: Vec<AdminInvite>,
    /// Total received bytes across local interfaces, if reported.
    pub total_rx_bytes: Option<u64>,
    /// Total transmitted bytes across local interfaces, if reported.
    pub total_tx_bytes: Option<u64>,
    /// Summary UDP defense mode from `/api/v1/status`, if reported.
    pub defense_mode: Option<String>,
    /// Summary active UDP defense ban count from `/api/v1/status`.
    pub active_bans: u64,
}

impl AdminSnapshot {
    /// Parses raw `/api/v1/status` JSON tolerantly across daemon schema versions.
    pub fn from_status_json(root: &Value) -> Self {
        let node = root.get("node").and_then(Value::as_object);
        let roster = root.get("roster").and_then(Value::as_object);
        let coord = root.get("coordinator").and_then(Value::as_object);
        let netmap = root.get("netmap").and_then(Value::as_object);

        let initialised = node
            .and_then(|n| n.get("initialised"))
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                node.and_then(|n| n.get("name")).is_some() || node.and_then(|n| n.get("node_id")).is_some()
            });

        let hub_name = str_field(node, "name")
            .or_else(|| str_val(root.get("node_name")))
            .or_else(|| str_val(root.get("hub_name")))
            .unwrap_or_else(|| "hub".to_owned());
        let hub_node_id = u64_field(node, "node_id");
        let hub_app4 = str_field(node, "app4").or_else(|| str_val(root.get("app_ipv4")));
        let hub_app6 = str_field(node, "app6");
        let mesh4 = str_field(node, "mesh4").or_else(|| str_field(roster, "mesh4"));
        let hub_roles = parse_role_list(node.and_then(|n| n.get("roles")));
        let spoke_endpoint = str_field(node, "spoke_endpoint");

        let roster_serial = u64_field(roster, "serial")
            .or_else(|| u64_val(root.get("roster_serial")))
            .unwrap_or(0);

        let coordinator_connected = coord
            .and_then(|c| c.get("connected"))
            .and_then(Value::as_bool)
            .or_else(|| root.get("coordinator_connected").and_then(Value::as_bool))
            .unwrap_or_else(|| matches!(str_field(coord, "state").as_deref(), Some("synced" | "connected")));
        let coordinator_node_id = u64_field(coord, "node_id");

        let enrolment = root.get("enrolment").and_then(Value::as_object).and_then(|e| {
            let state = str_field(Some(e), "state")?;
            if state == "member" {
                return None;
            }
            Some(AdminEnrolment {
                state,
                node_id: u64_field(Some(e), "node_id"),
                coordinator: u64_field(Some(e), "coordinator"),
                fingerprint: str_field(Some(e), "fingerprint"),
                last_error: str_field(Some(e), "last_error"),
            })
        });

        let (live_by_key, live_by_id, device_totals) = index_live_devices(root);
        let (netmap_by_key, netmap_by_id, netmap_peers) = index_netmap(netmap);
        let gossip_by_id = index_gossip(root);

        let peers = parse_peers(
            root,
            &netmap_peers,
            &live_by_key,
            &live_by_id,
            &netmap_by_key,
            &netmap_by_id,
            &gossip_by_id,
        );
        let spokes = parse_spokes(root, &live_by_key, &live_by_id, &netmap_by_key, &netmap_by_id);
        let invites = parse_invites(root, &netmap_peers);

        let defense_obj = root.get("defense").and_then(Value::as_object);
        let defense_mode = str_field(defense_obj, "mode");
        let active_bans = u64_field(defense_obj, "active_bans").unwrap_or(0);

        Self {
            initialised,
            hub_name,
            hub_node_id,
            hub_app4,
            hub_app6,
            mesh4,
            hub_roles,
            spoke_endpoint,
            roster_serial,
            coordinator_connected,
            coordinator_node_id,
            enrolment,
            peers,
            spokes,
            invites,
            total_rx_bytes: device_totals.map(|(rx, _)| rx),
            total_tx_bytes: device_totals.map(|(_, tx)| tx),
            defense_mode,
            active_bans,
        }
    }
}

/// Active UDP port defense ban entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminBan {
    /// Target IPv4, IPv6, or IPv6 `/64` CIDR prefix.
    pub target: String,
    /// Enforcement scope (e.g. `global` or `port`).
    pub scope: String,
    /// Origin (`manual` or `auto`).
    pub origin: String,
    /// Remaining seconds before auto-expiry, if timed.
    pub remaining_s: Option<u64>,
    /// Optional human reason string.
    pub reason: Option<String>,
}

/// Normalized adaptive UDP port defense snapshot parsed from `/api/v1/defense/{status,bans}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminDefenseSnapshot {
    /// Active defense mode (`enforce`, `monitor`, or `off`).
    pub mode: String,
    /// Active ban count.
    pub active_bans: u64,
    /// Cumulative dropped packet count.
    pub total_drops: u64,
    /// Ports currently operating in Flood Mode.
    pub flood_ports: Vec<u16>,
    /// Bounded list of active ban entries.
    pub bans: Vec<AdminBan>,
}

impl AdminDefenseSnapshot {
    /// Parses `/api/v1/defense/status` and `/api/v1/defense/bans` JSON documents.
    pub fn from_json(status: &Value, bans: &Value) -> Self {
        let mut parsed_bans = Vec::new();
        if let Some(arr) = bans.get("bans").and_then(Value::as_array) {
            for row in arr {
                let Some(obj) = row.as_object() else { continue };
                let Some(target) = str_field(Some(obj), "target").or_else(|| str_field(Some(obj), "key"))
                else {
                    continue;
                };
                parsed_bans.push(AdminBan {
                    target,
                    scope: str_field(Some(obj), "scope").unwrap_or_else(|| "-".to_owned()),
                    origin: str_field(Some(obj), "origin").unwrap_or_else(|| "-".to_owned()),
                    remaining_s: u64_field(Some(obj), "remaining_s"),
                    reason: str_field(Some(obj), "reason"),
                });
            }
        }
        let status_obj = status.as_object();
        let flood_ports = status
            .get("flood_ports")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|p| u16::try_from(p).ok())
                    .collect()
            })
            .unwrap_or_default();
        let active_bans = u64_field(status_obj, "active_bans")
            .unwrap_or_else(|| u64::try_from(parsed_bans.len()).unwrap_or(u64::MAX));
        let total_drops = u64_field(status_obj, "total_drops")
            .or_else(|| u64_field(status_obj, "dropped_total"))
            .unwrap_or(0);
        Self {
            mode: str_field(status_obj, "mode").unwrap_or_else(|| "off".to_owned()),
            active_bans,
            total_drops,
            flood_ports,
            bans: parsed_bans,
        }
    }
}

/// Unified overview response served by `GET /api/v1/admin/overview` so Web, iOS, and Android share
/// one canonical snapshot, topology graph, authority custody view, and permission catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOverview {
    /// Normalized mesh status snapshot.
    pub snapshot: AdminSnapshot,
    /// Server-computed mesh topology graph matching `hopak dash` and Web Graph.
    pub graph: MeshGraph,
    /// Authority key vault status.
    pub authority: AuthorityStatus,
    /// Derived UI metadata for the authority custody mode.
    pub custody: AuthorityCustodyView,
    /// Permission-filtered 9-section admin capability catalog.
    pub catalog: AdminCatalog,
}

type JsonMap<'a> = &'a serde_json::Map<String, Value>;

fn str_val(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(|s| sanitize_display_text(s).into_owned())
}

fn str_field(obj: Option<JsonMap<'_>>, key: &str) -> Option<String> {
    str_val(obj.and_then(|m| m.get(key)))
}

fn u64_val(val: Option<&Value>) -> Option<u64> {
    val.and_then(Value::as_u64)
}

fn u64_field(obj: Option<JsonMap<'_>>, key: &str) -> Option<u64> {
    u64_val(obj.and_then(|m| m.get(key)))
}

fn bool_field(obj: Option<JsonMap<'_>>, key: &str) -> Option<bool> {
    obj.and_then(|m| m.get(key)).and_then(Value::as_bool)
}

fn parse_role_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split(['+', ',']))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
            .map(|s| sanitize_display_text(s).into_owned())
            .collect(),
        Some(Value::String(s)) => s
            .split(['+', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-" && *s != "none")
            .map(|s| sanitize_display_text(s).into_owned())
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_str_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| sanitize_display_text(s).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn extract_host_ips(allowed_ips: &[String]) -> (Option<String>, Option<String>) {
    let mut v4 = None;
    let mut v6 = None;
    for entry in allowed_ips {
        let Some((addr, mask)) = entry.split_once('/') else {
            continue;
        };
        let addr = addr.trim();
        let mask = mask.trim();
        if mask == "32" && !addr.contains(':') && v4.is_none() {
            v4 = Some(addr.to_owned());
        } else if mask == "128" && addr.contains(':') && v6.is_none() {
            v6 = Some(addr.to_owned());
        }
    }
    (v4, v6)
}

#[expect(
    clippy::type_complexity,
    reason = "internal helper returning indexed live device maps and aggregate counters"
)]
fn index_live_devices(
    root: &Value,
) -> (
    BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
    Option<(u64, u64)>,
) {
    let mut by_key = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    let mut sum_rx = 0_u64;
    let mut sum_tx = 0_u64;
    let mut any_readable = false;

    if let Some(devs) = root.get("devices").and_then(Value::as_array) {
        for dev in devs {
            let Some(dev_obj) = dev.as_object() else { continue };
            let Some(peers) = dev_obj.get("peers").and_then(Value::as_array) else {
                continue;
            };
            any_readable = true;
            let dev_name = str_field(Some(dev_obj), "device").unwrap_or_else(|| "hpk0".to_owned());
            for peer in peers {
                let Some(p) = peer.as_object() else { continue };
                sum_rx = sum_rx.saturating_add(u64_field(Some(p), "rx_bytes").unwrap_or(0));
                sum_tx = sum_tx.saturating_add(u64_field(Some(p), "tx_bytes").unwrap_or(0));
                if let Some(key) = str_field(Some(p), "key") {
                    by_key.insert((dev_name.clone(), key), p);
                }
                if let Some(id) = u64_field(Some(p), "node_id") {
                    by_id.insert((dev_name.clone(), id), p);
                }
            }
        }
    }
    let totals = any_readable.then_some((sum_rx, sum_tx));
    (by_key, by_id, totals)
}

#[expect(
    clippy::type_complexity,
    reason = "internal helper returning indexed netmap lookup maps and peer references"
)]
fn index_netmap(
    netmap: Option<JsonMap<'_>>,
) -> (
    BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
    Vec<&serde_json::Map<String, Value>>,
) {
    let mut by_key = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    let mut list = Vec::new();
    if let Some(peers) = netmap.and_then(|n| n.get("peers")).and_then(Value::as_array) {
        for peer in peers {
            let Some(p) = peer.as_object() else { continue };
            list.push(p);
            let dev = str_field(Some(p), "device").unwrap_or_else(|| "hpk0".to_owned());
            if let Some(key) = str_field(Some(p), "key") {
                by_key.insert((dev.clone(), key), p);
            }
            if let Some(id) = u64_field(Some(p), "node_id") {
                by_id.insert((dev, id), p);
            }
        }
    }
    (by_key, by_id, list)
}

fn index_gossip(root: &Value) -> BTreeMap<u64, &serde_json::Map<String, Value>> {
    let mut by_id = BTreeMap::new();
    if let Some(peers) = root
        .get("gossip")
        .and_then(|g| g.get("peers"))
        .and_then(Value::as_array)
    {
        for gp in peers {
            if let Some(obj) = gp.as_object()
                && let Some(id) = u64_field(Some(obj), "node_id")
            {
                by_id.insert(id, obj);
            }
        }
    }
    by_id
}

fn lookup_peer<'a>(
    by_key: &BTreeMap<(String, String), &'a serde_json::Map<String, Value>>,
    by_id: &BTreeMap<(String, u64), &'a serde_json::Map<String, Value>>,
    dev: &str,
    key: Option<&str>,
    id: Option<u64>,
) -> Option<&'a serde_json::Map<String, Value>> {
    if let Some(k) = key
        && let Some(found) = by_key.get(&(dev.to_owned(), k.to_owned()))
    {
        return Some(*found);
    }
    if let Some(nid) = id
        && let Some(found) = by_id.get(&(dev.to_owned(), nid))
    {
        return Some(*found);
    }
    None
}

fn parse_peers(
    root: &Value,
    netmap_peers: &[&serde_json::Map<String, Value>],
    live_by_key: &BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    live_by_id: &BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
    netmap_by_key: &BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    netmap_by_id: &BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
    gossip_by_id: &BTreeMap<u64, &serde_json::Map<String, Value>>,
) -> Vec<AdminPeer> {
    let raw_list: Vec<&serde_json::Map<String, Value>> =
        if let Some(arr) = root.get("peers").and_then(Value::as_array) {
            arr.iter().filter_map(Value::as_object).collect()
        } else {
            netmap_peers
                .iter()
                .copied()
                .filter(|p| {
                    str_field(Some(*p), "device").as_deref() == Some("hpk0")
                        && str_field(Some(*p), "kind").as_deref() == Some("member")
                })
                .collect()
        };

    let mut out = Vec::new();
    for (idx, p) in raw_list.into_iter().enumerate() {
        if let Some(kind) = str_field(Some(p), "kind")
            && kind != "member"
        {
            continue;
        }
        let id = u64_field(Some(p), "node_id");
        let raw_key = str_field(Some(p), "key");
        let nm = lookup_peer(netmap_by_key, netmap_by_id, "hpk0", raw_key.as_deref(), id);
        let key = raw_key.or_else(|| str_field(nm, "key"));
        let live = lookup_peer(live_by_key, live_by_id, "hpk0", key.as_deref(), id);
        let gossip = id.and_then(|nid| gossip_by_id.get(&nid).copied());

        let allowed_ips = {
            let direct = parse_str_array(p.get("allowed_ips"));
            if direct.is_empty() {
                parse_str_array(nm.and_then(|m| m.get("allowed_ips")))
            } else {
                direct
            }
        };
        let (host_v4, host_v6) = extract_host_ips(&allowed_ips);
        let roles = {
            let direct = parse_role_list(p.get("roles"));
            if direct.is_empty() {
                parse_role_list(nm.and_then(|m| m.get("roles")))
            } else {
                direct
            }
        };

        out.push(AdminPeer {
            name: str_field(Some(p), "name")
                .or_else(|| str_field(nm, "name"))
                .unwrap_or_else(|| format!("node-{idx}")),
            node_id: id,
            app4: str_field(Some(p), "app4")
                .or_else(|| str_field(Some(p), "app_ipv4"))
                .or(host_v4),
            app6: str_field(Some(p), "app6").or(host_v6),
            allowed_ips,
            endpoint: str_field(live, "endpoint")
                .or_else(|| str_field(Some(p), "endpoint"))
                .or_else(|| str_field(nm, "first_endpoint"))
                .or_else(|| str_field(Some(p), "first_endpoint")),
            path: str_field(live, "path")
                .or_else(|| str_field(Some(p), "path"))
                .or_else(|| str_field(nm, "path")),
            path_detail: str_field(live, "path_detail")
                .or_else(|| str_field(Some(p), "path_detail"))
                .or_else(|| str_field(nm, "path_detail")),
            roles,
            tags: parse_role_list(p.get("tags")),
            key,
            handshake_age_s: u64_field(Some(p), "handshake_age_s")
                .or_else(|| u64_field(live, "handshake_age_s")),
            rx_bytes: u64_field(Some(p), "rx_bytes").or_else(|| u64_field(live, "rx_bytes")),
            tx_bytes: u64_field(Some(p), "tx_bytes").or_else(|| u64_field(live, "tx_bytes")),
            gossip_live: bool_field(Some(p), "gossip_live").or_else(|| bool_field(gossip, "live")),
            head_serial: u64_field(Some(p), "head_serial").or_else(|| u64_field(gossip, "serial")),
        });
    }
    out
}

fn parse_spokes(
    root: &Value,
    live_by_key: &BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    live_by_id: &BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
    netmap_by_key: &BTreeMap<(String, String), &serde_json::Map<String, Value>>,
    netmap_by_id: &BTreeMap<(String, u64), &serde_json::Map<String, Value>>,
) -> Vec<AdminSpoke> {
    let Some(arr) = root.get("spokes").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for (idx, raw) in arr.iter().enumerate() {
        let Some(s) = raw.as_object() else { continue };
        let id = u64_field(Some(s), "node_id");
        let key = str_field(Some(s), "key");
        let live = lookup_peer(live_by_key, live_by_id, "hpk-gw0", key.as_deref(), id);
        let nm = lookup_peer(netmap_by_key, netmap_by_id, "hpk-gw0", key.as_deref(), id);
        let allowed_ips = {
            let direct = parse_str_array(s.get("allowed_ips"));
            if direct.is_empty() {
                parse_str_array(nm.and_then(|m| m.get("allowed_ips")))
            } else {
                direct
            }
        };
        let (host_v4, host_v6) = extract_host_ips(&allowed_ips);
        out.push(AdminSpoke {
            name: str_field(Some(s), "name").unwrap_or_else(|| format!("spoke-{idx}")),
            node_id: id,
            gateway: u64_field(Some(s), "gateway"),
            gateway_name: str_field(Some(s), "gateway_name"),
            standing: str_field(Some(s), "standing").unwrap_or_else(|| "active".to_owned()),
            app4: str_field(Some(s), "app4")
                .or_else(|| str_field(Some(s), "app_ipv4"))
                .or(host_v4),
            app6: str_field(Some(s), "app6").or(host_v6),
            allowed_ips,
            exit_enabled: bool_field(Some(s), "exit")
                .or_else(|| bool_field(Some(s), "exit_enabled"))
                .unwrap_or(false),
            days_left: u64_field(Some(s), "days_left"),
            expiry_soon: bool_field(Some(s), "expiry_soon").unwrap_or(false),
            never_expires: bool_field(Some(s), "never_expires").unwrap_or(false),
            not_after: u64_field(Some(s), "not_after"),
            renewals: u64_field(Some(s), "renewals"),
            psk_held: bool_field(Some(s), "psk_held").unwrap_or(false),
            installed: bool_field(Some(s), "installed").unwrap_or(false),
            key,
            endpoint: str_field(Some(s), "endpoint").or_else(|| str_field(live, "endpoint")),
            handshake_age_s: u64_field(Some(s), "handshake_age_s")
                .or_else(|| u64_field(live, "handshake_age_s")),
            rx_bytes: u64_field(Some(s), "rx_bytes").or_else(|| u64_field(live, "rx_bytes")),
            tx_bytes: u64_field(Some(s), "tx_bytes").or_else(|| u64_field(live, "tx_bytes")),
        });
    }
    out
}

fn parse_invites(root: &Value, netmap_peers: &[&serde_json::Map<String, Value>]) -> Vec<AdminInvite> {
    if let Some(arr) = root.get("invites").and_then(Value::as_array) {
        return arr
            .iter()
            .enumerate()
            .filter_map(|(idx, raw)| {
                let obj = raw.as_object()?;
                Some(AdminInvite {
                    name: str_field(Some(obj), "name").unwrap_or_else(|| format!("invite-{idx}")),
                    node_id: u64_field(Some(obj), "node_id"),
                    not_after: u64_field(Some(obj), "not_after"),
                })
            })
            .collect();
    }
    netmap_peers
        .iter()
        .enumerate()
        .filter(|(_, p)| str_field(Some(**p), "kind").as_deref() == Some("invite"))
        .map(|(idx, p)| AdminInvite {
            name: str_field(Some(*p), "name").unwrap_or_else(|| format!("invite-{idx}")),
            node_id: u64_field(Some(*p), "node_id"),
            not_after: u64_field(Some(*p), "not_after"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_status_and_escapes_control_chars() {
        let doc = json!({
            "node": {
                "initialised": true,
                "name": "hub\x1b[31m",
                "node_id": 1,
                "app4": "100.80.7.1",
                "roles": ["coordinator", "gateway"]
            },
            "roster": { "serial": 7, "mesh4": "100.80.7.0/24" },
            "coordinator": { "connected": true, "node_id": 1 },
            "peers": [{
                "name": "box2",
                "node_id": 2,
                "app4": "100.80.7.2",
                "endpoint": "203.0.113.10:51822",
                "roles": ["relay"],
                "handshake_age_s": 12,
                "rx_bytes": 1000,
                "tx_bytes": 2000
            }],
            "spokes": [{
                "name": "my-iphone",
                "node_id": 3,
                "gateway": 1,
                "gateway_name": "hub",
                "app4": "100.80.7.3",
                "exit": true,
                "days_left": 140
            }]
        });
        let snap = AdminSnapshot::from_status_json(&doc);
        assert!(snap.initialised);
        assert_eq!(snap.hub_name, "hub?[31m");
        assert_eq!(snap.roster_serial, 7);
        assert!(snap.coordinator_connected);
        assert_eq!(snap.peers.len(), 1);
        assert_eq!(snap.peers[0].name, "box2");
        assert_eq!(snap.spokes.len(), 1);
        assert!(snap.spokes[0].exit_enabled);
    }

    #[test]
    fn parses_defense_snapshot() {
        let st = json!({ "mode": "enforce", "active_bans": 2, "total_drops": 42, "flood_ports": [51822] });
        let bans = json!({ "bans": [{ "target": "203.0.113.45", "scope": "global", "origin": "manual", "remaining_s": 300 }] });
        let def = AdminDefenseSnapshot::from_json(&st, &bans);
        assert_eq!(def.mode, "enforce");
        assert_eq!(def.active_bans, 2);
        assert_eq!(def.total_drops, 42);
        assert_eq!(def.flood_ports, [51822]);
        assert_eq!(def.bans.len(), 1);
        assert_eq!(def.bans[0].target, "203.0.113.45");
    }
}
