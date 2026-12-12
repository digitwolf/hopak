//! `hopak status [--json]` and `hopak admin spoke ls` (DESIGN.md sections 3.4, 9.3 and 15.5): the agent's
//! status document, as it is or as text.
//!
//! The JSON is the agent's document and is printed as it is. The text reads what it knows of it and shows
//! `-` for a field that is missing, so that an agent of another version still gets a status: the open
//! invites from `invites` (a list of `{"name", "node_id", "not_after"}`, which an agent of this version
//! may not send yet), the enrolment of a joining node from `enrolment`, and the coordinator's stream with
//! its transport and, when there is none, the reason. Every string of the document is printed escaped
//! ([`printable`]): the coordinator's notices reach it, and the coordinator is trusted for availability
//! alone.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopakd::LocalClient;
use serde_json::Value;

use hopak_update::state::{CachedUpdateState, SignatureStatus, read_cached_state};

use crate::defense::DefenseView;
use crate::untrusted::printable;

/// Attaches the local cached PQC update status (`<state_dir>/update-state.json`) to an agent status
/// document under `"update"`, when that file exists.
///
/// Leaving the document untouched when no cached file exists preserves backwards compatibility and
/// keeps `hopakd` strictly sandboxed (`ProtectSystem=strict`) with zero GitHub network access.
pub fn attach_cached_update(document: &mut Value, state_dir: &Path) {
    let Some(cached) = read_cached_state(&CachedUpdateState::path_in(state_dir)) else {
        return;
    };
    if let Value::Object(map) = document
        && let Ok(val) = serde_json::to_value(&cached)
    {
        map.insert("update".to_owned(), val);
    }
}

/// Whether an error chain contains an OS `PermissionDenied` cause.
fn is_permission_denied(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |e| e.source())
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied)
}

/// The agent's status document.
pub async fn fetch(agent_socket: &Path) -> anyhow::Result<Value> {
    let mut agent = LocalClient::connect(agent_socket).await.map_err(|err| {
        let context = if is_permission_denied(&err) {
            "the local agent is not reachable (permission denied: run with `sudo`)"
        } else {
            "the local agent is not reachable"
        };
        anyhow::Error::new(err).context(context)
    })?;
    let reply = agent
        .request(&wire::LocalRequest::from(Req::Status(wire::LocalStatus {})))
        .await
        .context("asking the local agent for its status")?;
    let Some(Reply::Status(status)) = reply.reply else {
        bail!("the local agent did not answer with its status");
    };
    serde_json::from_str(&status.json).context("the agent's status is no JSON")
}

/// An answer of the coordinator older than this many seconds is shown with its age.
const STALE_HEADS_S: u64 = 5;

fn tunnel(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(tun) = status.get("tunnel") else {
        return Ok(());
    };
    let Some(backend) = tun.get("backend").and_then(Value::as_str) else {
        return Ok(());
    };
    let extra_proto = tun
        .get("protocols")
        .and_then(Value::as_str)
        .map_or_else(String::new, |p| format!(", protocols {}", printable(p)));
    if backend != "quinn" {
        let extra_wg = tun
            .get("wg_port")
            .and_then(Value::as_u64)
            .map_or_else(String::new, |p| format!(", wg-port {p}"));
        let extra_gw = tun
            .get("gw_backend")
            .and_then(Value::as_str)
            .map_or_else(String::new, |g| format!(", gw-backend {}", printable(g)));
        writeln!(
            out,
            "tunnel: {} (wireguard fallback{extra_wg}{extra_gw}{extra_proto})",
            printable(backend),
        )?;
        return Ok(());
    }
    let field = |k: &str| tun.get(k).map_or_else(|| "-".to_owned(), text);
    let extra_port = tun
        .get("quic_port")
        .and_then(Value::as_u64)
        .map_or_else(String::new, |p| format!(", quic-port {p}"));
    let extra_gw = tun
        .get("gw_backend")
        .and_then(Value::as_str)
        .map_or_else(String::new, |g| format!(", gw-backend {}", printable(g)));
    let extra_gw_port = tun
        .get("gw_quic_port")
        .and_then(Value::as_u64)
        .map_or_else(String::new, |p| format!(", gw-quic-port {p}"));
    let extra_tcp = tun
        .get("tcp_fallback")
        .and_then(Value::as_str)
        .map_or_else(String::new, |mode| {
            let port = tun
                .get("tcp_fallback_port")
                .and_then(Value::as_u64)
                .unwrap_or(443);
            let active = tun
                .get("tcp_fallback_active_peers")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if mode == "off" {
                ", tcp-fallback off".to_owned()
            } else if active > 0 {
                format!(", tcp-fallback {mode}:{port} ({active} active)")
            } else {
                format!(", tcp-fallback {mode}:{port}")
            }
        });
    let extra_roots = if tun.get("custom_roots_enabled") == Some(&Value::Bool(true)) {
        let mode = tun.get("ca_trust").and_then(Value::as_str).unwrap_or("custom");
        format!(" [CUSTOM CA ROOTS: {}]", printable(mode))
    } else {
        String::new()
    };
    writeln!(
        out,
        "tunnel: quinn (cert-mode {}, kem {}, sig {}, \
         cc {}{extra_port}{extra_gw}{extra_gw_port}{extra_proto}{extra_tcp}){extra_roots}",
        field("cert_mode"),
        field("pq_kem"),
        field("pq_sig"),
        field("congestion"),
    )?;
    Ok(())
}

/// Actionable hint for a peer SPV violation string so operators know how to fix a rejected peer.
fn spv_remediation_hint(violation: &str) -> &'static str {
    let lower = violation.to_ascii_lowercase();
    if lower.contains("hardware root of trust") || lower.contains("software") {
        "issue a hardware-backed cert (TPM 2.0 / Secure Enclave / StrongBox) or relax \
         `--spv-preset permissive`"
    } else if lower.contains("not hardware-attested") {
        "enroll via verified hardware attestation or lower policy from `cnsa2-strict` to `hardware-rot`"
    } else if lower.contains("os ") || lower.contains("minimum required version") {
        "update the peer OS or lower `spv_min_os` in `/var/lib/hopak/settings`"
    } else if lower.contains("lacks required security posture") {
        "issue a 3-tier Owner-CA leaf carrying SPV claims (`hopak admin quic-ca bootstrap`)"
    } else if lower.contains("role") || lower.contains("tag") {
        "re-issue the peer leaf with the required `--role`/`--tag` claims"
    } else {
        "inspect local SPV policy (`spv_*` in `/var/lib/hopak/settings`) and peer certificate claims"
    }
}

/// Renders local SPV posture, verified peer postures, and SPV rejections (`DESIGN.md` §10.4).
fn spv_summary(status: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(spv) = status.get("spv").filter(|v| v.is_object()) else {
        return Ok(());
    };
    let policy = &spv["policy"];
    let req_hw = policy["require_hardware_rot"] == Value::Bool(true);
    let req_att = policy["require_attestation"] == Value::Bool(true);
    let preset_label = match (req_hw, req_att) {
        (true, true) => "cnsa2-strict",
        (true, false) => "hardware-rot",
        (false, true) => "attested-only",
        (false, false) => "permissive",
    };
    let mut extras = String::new();
    if let Some(rots) = policy["allowed_rots"].as_array().filter(|a| !a.is_empty()) {
        let joined: Vec<String> = rots.iter().map(text).collect();
        let _infallible = write!(extras, ", allowed-rots {}", joined.join(","));
    }
    if let Some(min_os) = policy["min_os"].as_str().filter(|s| !s.is_empty()) {
        let _infallible = write!(extras, ", min-os {}", printable(min_os));
    }
    let local = &spv["local"];
    let host_tpm = if local["host_tpm"] == Value::Bool(true) {
        "yes"
    } else {
        "no"
    };
    writeln!(
        out,
        "spv: policy {preset_label}{extras}; local {} (rot {}, {}, host-tpm {host_tpm})",
        text(&local["os"]),
        text(&local["rot"]),
        text(&local["attestation"]),
    )?;

    let peers = spv["peers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if !peers.is_empty() {
        writeln!(out, "spv peers ({}):", peers.len())?;
        for peer in peers {
            let roles = peer["roles"]
                .as_array()
                .map(|arr| arr.iter().map(text).collect::<Vec<_>>().join(","))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            writeln!(
                out,
                "  peer {}: rot {}, os {}, {}, epoch {}, roles {roles}",
                text(&peer["peer"]),
                text(&peer["rot"]),
                text(&peer["os"]),
                text(&peer["attestation"]),
                text(&peer["epoch"]),
            )?;
        }
    }

    let rejections = spv["rejections"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if !rejections.is_empty() {
        writeln!(out, "spv rejections ({}):", rejections.len())?;
        for rej in rejections {
            let violation = text(&rej["violation"]);
            let age = rej["at"]
                .as_u64()
                .map(|t| format!("{} s ago", now.saturating_sub(t)))
                .unwrap_or_else(|| "-".to_owned());
            let hint = spv_remediation_hint(&violation);
            writeln!(
                out,
                "  peer {} ({age}): {violation} (rot {}, os {}) -> {hint}",
                text(&rej["peer"]),
                text(&rej["rot"]),
                text(&rej["os"]),
            )?;
        }
    }
    Ok(())
}

/// Optional adaptive UDP port defense summary (`designs/udp-port-defense-firewall.md` section 3.3).
/// Omitted when the agent does not include a `defense` object.
fn defense(value: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(view) = DefenseView::parse(value) else {
        return Ok(());
    };
    let mut line = format!("defense: {}", view.mode);
    if let Some(ports) = view.flood_ports_label() {
        let _infallible = write!(line, " [FLOOD MODE: {ports}]");
    }
    if let Some(notrack) = &view.notrack {
        let _infallible = write!(line, " (notrack {notrack})");
    }
    if view.nflog_active == Some(false) {
        line.push_str(", nflog inactive");
    }
    if let Some((v4, v6, v6_net)) = view.bans_by_scope {
        let _infallible = write!(
            line,
            ", {} active ban(s) (v4 {v4}, v6 {v6}, v6/64 {v6_net})",
            view.active_bans
        );
    } else {
        let _infallible = write!(line, ", {} active ban(s)", view.active_bans);
    }
    if let Some(tracked) = view.tracked_sources {
        let _infallible = write!(line, ", {tracked} tracked source(s)");
    }
    let _infallible = write!(line, ", {} dropped", view.total_drops);
    writeln!(out, "{line}")?;
    Ok(())
}

/// Optional cached official GitHub PQC update summary attached by [`attach_cached_update`].
/// Omitted when no cached update state exists.
fn update_summary(value: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    let current = obj
        .get("current_version")
        .and_then(Value::as_str)
        .map_or_else(|| "-".to_owned(), |s| printable(s).into_owned());
    let latest = obj
        .get("latest_version")
        .and_then(Value::as_str)
        .map(|s| printable(s).into_owned());
    let available = obj
        .get("update_available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sig_label = obj
        .get("signature_status")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_value::<SignatureStatus>(Value::String(s.to_owned())).ok())
        .map_or_else(|| "unchecked", SignatureStatus::as_str);
    if available && let Some(latest) = latest {
        writeln!(
            out,
            "update: {current} -> {latest} available ({sig_label}; run `sudo hopak update apply`)"
        )?;
    } else if let Some(latest) = latest {
        writeln!(
            out,
            "update: {current} (up to date, latest {latest}, {sig_label})"
        )?;
    } else {
        writeln!(out, "update: {current} ({sig_label})")?;
    }
    Ok(())
}

/// A field's text, escaped, or `-`.
fn text(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::String(text) => printable(text).into_owned(),
        other => printable(&other.to_string()).into_owned(),
    }
}

/// The status as text: the node, its roster, the coordinator, the cache, the peers and the spokes.
pub fn render(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let node = &status["node"];
    let now = status["now"].as_u64().unwrap_or(0);
    if node["initialised"] != Value::Bool(true) {
        writeln!(
            out,
            "node: no mesh yet (run hopak admin init, or hopak join); identity {}",
            text(&node["identity"])
        )?;
        enrolment(&status["enrolment"], now, out)?;
        return Ok(());
    }
    writeln!(
        out,
        "node: {} (node {}), roles {}, mesh {}",
        text(&node["name"]),
        text(&node["node_id"]),
        text(&node["roles"]),
        text(&node["mesh_id"])
    )?;
    let roster = &status["roster"];
    if roster.is_null() {
        writeln!(out, "roster: none")?;
    } else {
        writeln!(
            out,
            "roster: version {}, {} member(s), {} device(s), mesh4 {}, MTU {}",
            text(&roster["serial"]),
            text(&roster["members"]),
            text(&roster["spokes"]),
            text(&roster["mesh4"]),
            text(&roster["mtu"])
        )?;
        if !roster["equivocation"].is_null() {
            writeln!(out, "ALARM: equivocation: {}", text(&roster["equivocation"]))?;
        }
        roster_from(&roster["from"], now, out)?;
    }
    freshness(&status["freshness"], now, out)?;
    invites(status, now, out)?;
    coordinator(&status["coordinator"], now, out)?;
    gossip(&status["gossip"], now, out)?;
    paths(&status["paths"], out)?;
    enrolment(&status["enrolment"], now, out)?;
    let cache = &status["cache"];
    cache_line(cache, now, out)?;
    for key in ["detail", "write_error"] {
        if !cache[key].is_null() {
            writeln!(out, "  {}", text(&cache[key]))?;
        }
    }
    if let Some(error) = status.pointer("/netmap/error").filter(|error| !error.is_null()) {
        writeln!(out, "netmap: {}", text(error))?;
    }
    if !status["apply_error"].is_null() {
        writeln!(out, "interfaces: {}", text(&status["apply_error"]))?;
    }
    forwarding(&status["forwarding"], now, out)?;
    exit(&status["exit"], out)?;
    mesh_names(&status["dns"], out)?;
    tunnel(status, out)?;
    spv_summary(status, now, out)?;
    defense(&status["defense"], out)?;
    update_summary(&status["update"], out)?;
    devices(&status["devices"], out)?;
    spokes(status, out)?;
    let refused = status["refused"].as_u64().unwrap_or(0);
    if refused > 0 {
        writeln!(out, "refused signed objects since start: {refused}")?;
    }
    Ok(())
}

/// Live peers on each tunnel device (`hpk0`, `hpk-gw0`).
fn devices(devices: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    for device in devices.as_array().into_iter().flatten() {
        let peers = device["peers"].as_array();
        writeln!(
            out,
            "{}: {}",
            text(&device["device"]),
            peers.map_or_else(
                || text(&device["error"]),
                |peers| format!("{} peer(s)", peers.len())
            )
        )?;
        for peer in peers.into_iter().flatten() {
            let visible = if peer["gateway_visible"] == Value::Bool(true) {
                ", gateway-visible"
            } else {
                ""
            };
            let peer_path = format_peer_path(&peer["path"], &peer["relay"]);
            writeln!(
                out,
                "  {} {} (node {}): endpoint {}, handshake {} s ago, rx {} tx {}{peer_path}{visible}",
                // A spoke is a device where a user reads it (decision-log row 136).
                match peer["kind"].as_str() {
                    Some("spoke") => "device".to_owned(),
                    _ => text(&peer["kind"]),
                },
                text(&peer["name"]),
                text(&peer["node_id"]),
                text(&peer["endpoint"]),
                text(&peer["handshake_age_s"]),
                text(&peer["rx_bytes"]),
                text(&peer["tx_bytes"])
            )?;
        }
    }
    Ok(())
}

/// Formats a peer's optional path summary (`", path direct"` or `", path relayed via node 1"`).
fn format_peer_path(path: &Value, relay: &Value) -> String {
    let Some(state) = path.as_str() else {
        return String::new();
    };
    let via = relay
        .as_u64()
        .map_or_else(String::new, |node| format!(" via node {node}"));
    format!(", path {}{via}", printable(state))
}

/// Roster freshness and local witness state (DESIGN.md section 10.3). Nothing when absent or null.
fn freshness(fresh: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    if !fresh.is_object() {
        return Ok(());
    }
    let state = text(&fresh["state"]);
    let mode = text(&fresh["mode"]);
    let witnesses = text(&fresh["witnesses"]);
    let quorum = text(&fresh["quorum"]);
    let cut_down = if fresh["cut_down"] == Value::Bool(true) {
        ", cut down to relays and coordinator"
    } else {
        ""
    };
    let horizon = match fresh["fresh_until"].as_u64() {
        Some(until) if until > now => format!(", fresh for {} s", until.saturating_sub(now)),
        Some(until) => format!(", expired {} s ago", now.saturating_sub(until)),
        None => String::new(),
    };
    let witness_note = if fresh["is_witness"] == Value::Bool(true) {
        match age(&fresh["own_statement_at"], now) {
            Some(secs) => format!("; witness (signed {secs} s ago)"),
            None => "; witness (no statement signed yet)".to_owned(),
        }
    } else {
        String::new()
    };
    writeln!(
        out,
        "freshness: {state} (mode {mode}{cut_down}, {witnesses}/{quorum} witness(es){horizon}){witness_note}"
    )?;
    Ok(())
}

/// Path-manager candidates and per-peer path states (DESIGN.md section 6.6, ISSUES #97). Nothing when
/// absent or empty.
fn paths(paths: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    if !paths.is_object() {
        return Ok(());
    }
    let peers = paths["peers"].as_array().map(Vec::as_slice).unwrap_or_default();
    let candidates = paths["candidates"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if peers.is_empty() && candidates.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "paths: epoch {}, {} candidate(s), {} peer(s)",
        text(&paths["epoch"]),
        candidates.len(),
        peers.len()
    )?;
    for peer in peers {
        let state = text(&peer["state"]);
        let detail = peer["detail"]
            .as_str()
            .filter(|detail| *detail != state)
            .map_or_else(String::new, |detail| format!(" ({})", printable(detail)));
        let via = peer["relay"]
            .as_u64()
            .map_or_else(String::new, |node| format!(" via node {node}"));
        let round = peer["round"]
            .as_u64()
            .map_or_else(String::new, |round| format!(" round {round}"));
        writeln!(
            out,
            "  {} (node {}): {state}{detail}{via}{round}",
            text(&peer["name"]),
            text(&peer["node_id"])
        )?;
    }
    Ok(())
}

/// Mesh names (DESIGN.md section 7.4): where the agent answers them and whether this computer asks it.
/// Nothing before a roster, and nothing from an agent without mesh DNS.
fn mesh_names(dns: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(suffix) = dns["suffix"].as_str() else {
        return Ok(());
    };
    let listen = names(&dns["listen"]);
    let answered = if listen.is_empty() {
        "not answered yet".to_owned()
    } else {
        format!("answered on {}", listen.join(", "))
    };
    let asked = match dns.pointer("/resolver/state").and_then(Value::as_str) {
        Some("set") => "systemd-resolved asks the agent for them",
        Some("absent") => "no systemd-resolved on this computer, so they work only when asked of the agent",
        Some("failed") => "systemd-resolved did not take the agent's settings (hopak doctor says why)",
        Some("unmanaged") => "the agent runs no resolvectl, so this computer does not ask it",
        _ => "systemd-resolved is not told yet",
    };
    writeln!(out, "mesh names: <name>.{suffix}, {answered}; {asked}")?;
    for fault in dns["bind_errors"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "  not answered on {}: {}",
            text(&fault["address"]),
            text(&fault["error"])
        )?;
    }
    Ok(())
}

/// Where the roster in force came from (decision-log row 131): the command line, the coordinator, a peer's
/// sync stream or the cache, and when. Nothing from an agent that does not say.
fn roster_from(from: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    if from.is_null() {
        return Ok(());
    }
    let node = from["node_id"]
        .as_u64()
        .map_or_else(String::new, |node| format!(" node {node}"));
    let via = from["via"]
        .as_str()
        .map_or_else(String::new, |via| format!(" over {}", printable(via)));
    let when = age(&from["at"], now).map_or_else(String::new, |secs| format!(", {secs} s ago"));
    writeln!(out, "  from {}{node}{via}{when}", text(&from["source"]))?;
    Ok(())
}

/// Gossip and peer sync (DESIGN.md sections 4.3 and 10.3, decision-log row 131): where the in-band socket
/// and the sync listener are bound, or why not, and for each peer its session, the last `Head` either way
/// and the last sync, with the datagrams and streams dropped. Nothing from an agent that binds neither and
/// knows no peer, or that says nothing of them.
fn gossip(gossip: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let peers = gossip["peers"].as_array().map(Vec::as_slice).unwrap_or_default();
    let quiet = |part: &Value| part["address"].is_null() && part["error"].is_null();
    if gossip.is_null() || (quiet(&gossip["in_band"]) && quiet(&gossip["sync"]) && peers.is_empty()) {
        return Ok(());
    }
    let bound = |part: &Value| match (part["address"].as_str(), part["error"].as_str()) {
        (Some(address), _) => printable(address).into_owned(),
        (None, Some(error)) => format!("not bound ({})", printable(error)),
        (None, None) => "-".to_owned(),
    };
    let (in_band, sync) = (&gossip["in_band"], &gossip["sync"]);
    writeln!(
        out,
        "gossip: in-band {}, sync {} ({} session(s) in, {} out)",
        bound(in_band),
        bound(sync),
        text(&sync["sessions_in"]),
        text(&sync["sessions_out"])
    )?;
    if !in_band["holder"].is_null() {
        let holder = text(&in_band["holder"]);
        writeln!(
            out,
            "  the in-band port is held by {holder}: no gossip on this node"
        )?;
    }
    if !sync["holder"].is_null() {
        writeln!(out, "  the sync port is held by {}", text(&sync["holder"]))?;
    }
    let head = |at: &Value, serial: &Value| {
        age(at, now).map_or_else(
            || "none".to_owned(),
            |secs| format!("roster {} {secs} s ago", text(serial)),
        )
    };
    for peer in peers {
        let session = if peer["live"] == Value::Bool(true) {
            "live"
        } else {
            "no session"
        };
        writeln!(
            out,
            "  {} (node {}): {session}; head sent {}, received {}; syncs {} out, {} in",
            text(&peer["name"]),
            text(&peer["node_id"]),
            head(&peer["head_sent_at"], &peer["head_sent_serial"]),
            head(&peer["head_received_at"], &peer["serial"]),
            text(&peer["syncs_out"]),
            text(&peer["syncs_in"])
        )?;
        if let Some(secs) = age(&peer["last_sync_at"], now) {
            let error = peer["last_sync_error"]
                .as_str()
                .map_or_else(String::new, |error| format!(", {}", printable(error)));
            writeln!(
                out,
                "    last sync {} {secs} s ago: {} roster(s), {} record(s), {} refused{error}",
                text(&peer["last_sync_dir"]),
                text(&peer["last_sync_rosters"]),
                text(&peer["last_sync_records"]),
                text(&peer["last_sync_refused"])
            )?;
        }
    }
    let counters = &gossip["counters"];
    let count = |key: &str| counters[key].as_u64().unwrap_or(0);
    let dropped = ["ignored", "rejected", "unhandled", "streams_refused"].map(count);
    if dropped.iter().any(|count| *count > 0) {
        let [ignored, rejected, unhandled, streams] = dropped;
        writeln!(
            out,
            "  dropped: {ignored} datagram(s) not from a member's port 8766, {rejected} malformed, \
             {unhandled} not handled yet; {streams} sync stream(s) refused"
        )?;
    }
    Ok(())
}

/// The forwarding flags of a gateway (DESIGN.md sections 6.7 and 9.2): how many the agent keeps for its
/// roles, which are on while its table is in force and off while it is not, how often it found them reset,
/// a refusal and the faults. Nothing for a node that wants none and holds none.
fn forwarding(forwarding: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let count = |key: &str| forwarding[key].as_array().map(Vec::len).unwrap_or(0);
    let (wanted, kept) = (count("wanted"), count("kept"));
    let resets = forwarding["resets"].as_u64().unwrap_or(0);
    if wanted == 0 && kept == 0 && forwarding["refused"].is_null() && count("faults") == 0 {
        return Ok(());
    }
    let reset = match (resets, age(&forwarding["last_reset_at"], now)) {
        (0, _) => String::new(),
        (n, Some(secs)) => format!(", found reset {n} time(s), last {secs} s ago"),
        (n, None) => format!(", found reset {n} time(s)"),
    };
    writeln!(
        out,
        "forwarding: {wanted} flag(s) wanted, {kept} kept by the agent{reset}"
    )?;
    if !forwarding["refused"].is_null() {
        writeln!(
            out,
            "  refused: the kernel has no {} (Linux 6.17); no flag is written",
            text(&forwarding["refused"])
        )?;
    }
    for fault in forwarding["faults"].as_array().into_iter().flatten() {
        writeln!(out, "  fault: {}", text(fault))?;
    }
    Ok(())
}

/// The internet exit of a gateway (DESIGN.md section 9.2, decision-log row 138): how many devices go out
/// through which uplinks, then, from an agent that drives devices, each uplink's forwarding flag, whether the
/// agent set it or found it on, table `inet hopak-exit`, the resets and the faults. Nothing while no device
/// has the exit here and the agent owns no flag, keeps no exit table and reports no fault, which is every
/// node without an exit and every agent from before it.
fn exit(exit: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let devices = exit["spokes"].as_array().map(Vec::len).unwrap_or(0);
    let flags = &exit["flags"];
    let owned = names(&flags["owned"]);
    let faults = names(&flags["faults"]);
    let table = flags["exit_table"] == Value::Bool(true);
    if devices == 0 && owned.is_empty() && faults.is_empty() && !table {
        return Ok(());
    }
    let uplinks = exit["uplinks"].is_array().then(|| names(&exit["uplinks"]));
    let given = if exit["uplinks_from"] == "given" {
        " (as given, not read)"
    } else {
        ""
    };
    match uplinks.as_deref() {
        _ if devices == 0 => writeln!(out, "internet exit: no device here")?,
        None => writeln!(
            out,
            "internet exit: {devices} device(s), through uplinks not known yet"
        )?,
        Some([]) => writeln!(
            out,
            "internet exit: {devices} device(s), but no IPv4 default route: they reach only the mesh{given}"
        )?,
        Some(uplinks) => writeln!(
            out,
            "internet exit: {devices} device(s) through {}{given}",
            uplinks.join(", ")
        )?,
    }
    if !exit["uplinks_error"].is_null() {
        writeln!(
            out,
            "  reading the default route failed: {}",
            text(&exit["uplinks_error"])
        )?;
    }
    if flags.is_object() {
        exit_flags(flags, uplinks.as_deref(), &owned, out)?;
        for fault in faults {
            writeln!(out, "  fault: {fault}")?;
        }
    }
    Ok(())
}

/// [`exit`]'s lines on the uplink flags and table `inet hopak-exit`: one line for each uplink and each flag
/// the agent keeps, in the order of their names; a flag kept on an interface that the known `uplinks` no
/// longer hold is the agent's to clear at its next apply.
fn exit_flags(
    flags: &Value,
    uplinks: Option<&[String]>,
    owned: &[String],
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let found_on = names(&flags["found_on"]);
    let every: BTreeSet<&String> = uplinks
        .into_iter()
        .flatten()
        .chain(owned)
        .chain(&found_on)
        .collect();
    for name in every {
        let flag = if owned.contains(name) {
            "forwarding flag set by the agent, which clears it when the exit ends"
        } else if found_on.contains(name) {
            "forwarding flag found on, which the agent leaves on"
        } else {
            "forwarding flag neither set by the agent nor found on; sudo hopak doctor reads it"
        };
        let gone = match uplinks {
            Some(uplinks) if !uplinks.contains(name) => "; no longer an uplink",
            Some(_) | None => "",
        };
        writeln!(out, "  uplink {name}: {flag}{gone}")?;
    }
    let table = match (flags["exit_table"] == Value::Bool(true), owned.is_empty()) {
        (true, false) => "loaded",
        (true, true) => "loaded, although the agent owns no uplink flag",
        (false, false) => "not loaded",
        (false, true) => "not needed: the agent owns no uplink flag",
    };
    writeln!(out, "  table inet hopak-exit: {table}")?;
    let resets = flags["resets"].as_u64().unwrap_or(0);
    if resets > 0 {
        writeln!(
            out,
            "  the agent found a flag it owns reset {resets} time(s) since it started, and set it again"
        )?;
    }
    Ok(())
}

/// The strings of a list, escaped; none for anything else.
fn names(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().map(text).collect()
}

/// Seconds from `at` to `now`, if `at` is a time.
fn age(at: &Value, now: u64) -> Option<u64> {
    at.as_u64().map(|at| now.saturating_sub(at))
}

/// The coordinator's line: whether the agent's stream is open, over which transport, and the roster the
/// coordinator holds; without a stream, why there is none or why the last one failed.
fn coordinator(coord: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let transport = coord["transport"]
        .as_str()
        .map_or_else(String::new, |transport| format!(" over {}", printable(transport)));
    if coord["connected"] == Value::Bool(true) {
        // The agent asks the coordinator for its heads before it answers; an older answer says how old.
        let stale = age(&coord["heads_at"], now)
            .filter(|secs| *secs > STALE_HEADS_S)
            .map_or_else(String::new, |secs| format!(" (its answer of {secs} s ago)"));
        writeln!(
            out,
            "coordinator: connected{transport}, holds roster {}{stale}",
            text(&coord["roster_serial"])
        )?;
    } else if let Some(reason) = coord["reason"].as_str() {
        writeln!(out, "coordinator: no stream: {}", printable(reason))?;
    } else {
        writeln!(
            out,
            "coordinator: not connected{transport} ({})",
            text(&coord["last_error"])
        )?;
    }
    Ok(())
}

/// When something lapses, from `now`.
fn lapse(not_after: &Value, now: u64) -> String {
    match not_after.as_u64() {
        Some(at) if at > now => format!("lapses at {at}, in {} s", at.saturating_sub(now)),
        Some(at) => format!("lapsed at {at}, {} s ago", now.saturating_sub(at)),
        None => "lapses at -".to_owned(),
    }
}

/// The open invites of the roster: name, node id and expiry (DESIGN.md section 3.4); then the lapsed ones,
/// which hold their names until `hopak admin revoke` withdraws them. A document without an `invites` list
/// gives the node ids of the invite peers its netmap holds, on the hosts that hold them.
fn invites(status: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(invites) = status["invites"].as_array() else {
        let peers = status.pointer("/netmap/peers").and_then(Value::as_array);
        let nodes: Vec<String> = peers
            .into_iter()
            .flatten()
            .filter(|peer| peer["kind"] == "invite")
            .map(|peer| text(&peer["node_id"]))
            .collect();
        if !nodes.is_empty() {
            writeln!(
                out,
                "open invites: node {} (this agent's status names no names or expiries)",
                nodes.join(", node ")
            )?;
        }
        return Ok(());
    };
    let (open, lapsed): (Vec<&Value>, Vec<&Value>) = invites
        .iter()
        .partition(|invite| invite["not_after"].as_u64().is_none_or(|at| at > now));
    if open.is_empty() {
        writeln!(out, "open invites: none")?;
    } else {
        writeln!(out, "open invites:")?;
    }
    for invite in open {
        writeln!(
            out,
            "  {} (node {}): {}",
            text(&invite["name"]),
            text(&invite["node_id"]),
            lapse(&invite["not_after"], now)
        )?;
    }
    if !lapsed.is_empty() {
        let names: Vec<String> = lapsed
            .iter()
            .map(|invite| format!("{} (node {})", text(&invite["name"]), text(&invite["node_id"])))
            .collect();
        writeln!(
            out,
            "lapsed invites, which hold their names: {}; hopak admin revoke <name> withdraws one",
            names.join(", ")
        )?;
    }
    Ok(())
}

/// A joining node's enrolment (DESIGN.md section 3.4): its state, its invite, the key in use and the
/// fingerprint to compare. Nothing when the document has none.
fn enrolment(enrolment: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    if !enrolment.is_object() {
        return Ok(());
    }
    let since = age(&enrolment["since"], now).map_or_else(String::new, |secs| format!(" for {secs} s"));
    writeln!(
        out,
        "enrolment: {}{since}: node {}, coordinator node {}, key in use: {}, seed held: {}, invite {}",
        text(&enrolment["state"]),
        text(&enrolment["node_id"]),
        text(&enrolment["coordinator"]),
        text(&enrolment["key_in_use"]),
        text(&enrolment["seed_held"]),
        lapse(&enrolment["not_after"], now)
    )?;
    if !enrolment["fingerprint"].is_null() {
        writeln!(
            out,
            "  enrolment fingerprint: {}",
            text(&enrolment["fingerprint"])
        )?;
    }
    if !enrolment["last_error"].is_null() {
        writeln!(out, "  last error: {}", text(&enrolment["last_error"]))?;
    }
    Ok(())
}

/// The cache's line: whether a generation is on disk, which file and which roster, and how it stood at
/// start.
fn cache_line(cache: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    let state = text(&cache["state"]);
    let file = text(&cache["generation"]);
    let serial = text(&cache["serial"]);
    match state.as_str() {
        "written" => {
            // `false` means the write replaced no generation it could read; it claims nothing about
            // `cache.bin.prev`, which may still hold an older good one.
            let previous = if cache["previous_kept"] == Value::Bool(true) {
                ", previous generation kept"
            } else {
                ""
            };
            let ago = age(&cache["written_at"], now).map_or_else(|| "-".to_owned(), |secs| secs.to_string());
            writeln!(
                out,
                "cache: written {ago} s ago: roster {serial} in {file}{previous} (at start: {})",
                text(&cache["at_start"])
            )?;
        }
        "none" => writeln!(out, "cache: none: no roster applied and written yet")?,
        _ if !cache["generation"].is_null() => writeln!(out, "cache: {state}: roster {serial} from {file}")?,
        _ => writeln!(out, "cache: {state}")?,
    }
    Ok(())
}

/// The spokes, called devices (decision-log row 136): name, node, standing, expiry and renewals; those near
/// expiry or never expiring are flagged, with the command that renews them; one with the internet exit says
/// "internet through" its gateway's name, or "here" on that gateway (DESIGN.md section 9.1, row 138). A
/// device of another gateway names it, which holds its preshared key; one of this gateway says whether its
/// key is here and its peer installed, and what to do when its key is missing. The devices prepared here and
/// waiting for the authority machine follow (section 9.1, shape 2).
pub fn spokes(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let spokes = status["spokes"].as_array().map(Vec::as_slice).unwrap_or(&[][..]);
    if spokes.is_empty() {
        writeln!(
            out,
            "devices: none (add a phone, tablet or laptop: sudo hopak admin device add NAME)"
        )?;
    } else {
        writeln!(out, "devices:")?;
    }
    let yes_no = |value: &Value| if *value == Value::Bool(true) { "yes" } else { "no" };
    let me = status.pointer("/node/node_id").and_then(Value::as_u64);
    for spoke in spokes {
        let name = text(&spoke["name"]);
        let expiry = if spoke["never_expires"] == Value::Bool(true) {
            format!("never expires: give it one with hopak admin device renew {name} --expires 180d")
        } else if spoke["expiry_soon"] == Value::Bool(true) {
            format!(
                "{} day(s) left: renew it with hopak admin device renew {name}",
                text(&spoke["days_left"])
            )
        } else if spoke["days_left"].is_null() {
            format!("expired: renew it with hopak admin device renew {name}")
        } else {
            format!("{} day(s) left", text(&spoke["days_left"]))
        };
        let standing = match spoke["standing"].as_str() {
            Some("lapsed") => "expired".to_owned(),
            _ => text(&spoke["standing"]),
        };
        let gateway = spoke["gateway"].as_u64();
        let here = if gateway.is_some() && gateway == me {
            let x509_installed =
                spoke["quic_spki_pinned"] == Value::Bool(true) && spoke["installed"] == Value::Bool(true);
            let missing = if spoke["psk_held"] == Value::Bool(true) || x509_installed {
                String::new()
            } else {
                format!(
                    " (its preshared key is not here, so it cannot connect: remove it with sudo hopak admin \
                     device rm {name} on the computer with the authority key, and add it again)"
                )
            };
            if x509_installed && spoke["psk_held"] != Value::Bool(true) {
                "authenticated by X.509 certificate, on this hub: yes".to_owned()
            } else {
                format!(
                    "preshared key held: {}, on this hub: {}{missing}",
                    yes_no(&spoke["psk_held"]),
                    yes_no(&spoke["installed"])
                )
            }
        } else {
            let through = spoke["gateway_name"].as_str().map_or_else(
                || format!("node {}", text(&spoke["gateway"])),
                |name| printable(name).into_owned(),
            );
            if spoke["quic_spki_pinned"] == Value::Bool(true) {
                format!("connects through {through} (X.509 certificate)")
            } else {
                format!("connects through {through}, which holds its preshared key")
            }
        };
        writeln!(
            out,
            "  {name} (node {}): {standing}, {expiry}, renewed {} time(s), {here}{}",
            text(&spoke["node_id"]),
            text(&spoke["renewals"]),
            internet(spoke, me)
        )?;
    }
    prepared(status, out)
}

/// The devices prepared on this gateway that wait for the authority machine to sign them (DESIGN.md section
/// 9.1, shape 2): their names and how long they wait, with what to do.
fn prepared(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let waiting: Vec<&Value> = status["prepared"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter(|device| device["state"] == "waiting")
        .collect();
    if waiting.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "waiting to be signed: run the line hopak device prepare printed on the computer with the authority \
         key"
    )?;
    for device in waiting {
        let minutes = device["expires_in_s"]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |secs| secs.div_ceil(60).to_string());
        writeln!(
            out,
            "  {} (public key {}): forgotten in {minutes} min unless it is signed",
            text(&device["name"]),
            text(&device["key"])
        )?;
    }
    Ok(())
}

/// The mark of a device with the internet exit (DESIGN.md section 9.1, decision-log row 138): ", internet
/// through" its gateway, by name, or "here" on that gateway alone; `me` is this node's id. The roster
/// lists every device on every node, and only its own gateway forwards for it. Nothing for a device without
/// the grant, or from an agent that does not say.
fn internet(spoke: &Value, me: Option<u64>) -> String {
    if spoke["exit"] != Value::Bool(true) {
        return String::new();
    }
    let gateway = spoke["gateway"].as_u64();
    let through = match (gateway, spoke["gateway_name"].as_str()) {
        (Some(gateway), _) if Some(gateway) == me => "here".to_owned(),
        (_, Some(name)) => printable(name).into_owned(),
        (_, None) => format!("node {}", text(&spoke["gateway"])),
    };
    format!(", internet through {through}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(status: &Value) -> String {
        let mut out = Vec::new();
        render(status, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn an_old_answer_of_the_coordinator_and_a_restore_from_the_previous_generation_are_named() {
        let status = serde_json::json!({
            "node": { "initialised": true },
            "now": 1_000,
            "coordinator": { "connected": true, "roster_serial": 4, "heads_at": 900 },
            "cache": {
                "state": "restored from the previous generation",
                "generation": "cache.bin.prev",
                "serial": 3,
                "detail": "the newest failed its checksum",
            },
        });
        let text = rendered(&status);
        assert!(
            text.contains("holds roster 4 (its answer of 100 s ago)\n"),
            "{text}"
        );
        assert!(
            text.contains("cache: restored from the previous generation: roster 3 from cache.bin.prev\n"),
            "{text}"
        );
        assert!(text.contains("  the newest failed its checksum\n"), "{text}");

        let fresh = serde_json::json!({
            "node": { "initialised": true },
            "now": 1_000,
            "coordinator": { "connected": true, "roster_serial": 4, "heads_at": 999 },
            "cache": { "state": "none" },
        });
        let text = rendered(&fresh);
        assert!(text.contains("holds roster 4\n"), "{text}");
        assert!(
            text.contains("cache: none: no roster applied and written yet\n"),
            "{text}"
        );
    }

    #[test]
    fn the_coordinator_line_names_its_transport_and_the_reason_there_is_no_stream() {
        let node = serde_json::json!({ "initialised": true });
        let over_tcp = serde_json::json!({
            "node": node, "now": 1_000,
            "coordinator": { "connected": true, "transport": "tcp", "roster_serial": 7, "heads_at": 1_000 },
        });
        assert!(
            rendered(&over_tcp).contains("coordinator: connected over tcp, holds roster 7\n"),
            "{}",
            rendered(&over_tcp)
        );
        let without = serde_json::json!({
            "node": node, "now": 1_000,
            "coordinator": { "connected": false, "transport": null, "reason": "no roster yet",
                             "last_error": "refused" },
        });
        let text = rendered(&without);
        assert!(text.contains("coordinator: no stream: no roster yet\n"), "{text}");
        assert!(!text.contains("refused"), "{text}");
        let failed = serde_json::json!({
            "node": node, "now": 1_000,
            "coordinator": { "connected": false, "transport": "unix", "last_error": "connection refused" },
        });
        let text = rendered(&failed);
        assert!(
            text.contains("coordinator: not connected over unix (connection refused)\n"),
            "{text}"
        );
    }

    #[test]
    fn text_from_the_coordinator_is_printed_escaped() {
        let forged = "x\nhpk1.AAAA\x1b[8m";
        let status = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "coordinator": { "connected": false, "transport": "tcp\r", "reason": forged },
            "enrolment": { "state": "enrolling", "last_error": forged },
            "apply_error": forged,
        });
        let text = rendered(&status);
        assert!(!text.contains('\x1b') && !text.contains('\r'), "{text:?}");
        assert!(!text.lines().any(|line| line.starts_with("hpk1.")), "{text}");
        assert!(
            text.contains("coordinator: no stream: x\\nhpk1.AAAA\\u{1b}[8m\n"),
            "{text}"
        );
        assert!(text.contains("  last error: x\\nhpk1.AAAA"), "{text}");
    }

    #[test]
    fn a_gateways_forwarding_flags_their_resets_a_refusal_and_faults_are_shown() {
        let flags = [
            "net.ipv4.conf.hpk0.forwarding",
            "net.ipv4.conf.hpk-gw0.forwarding",
            "net.ipv6.conf.hpk0.force_forwarding",
            "net.ipv6.conf.hpk-gw0.force_forwarding",
        ];
        let gateway = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "forwarding": {
                "wanted": flags, "kept": flags, "refused": null, "faults": [],
                "resets": 2, "last_reset_at": 940,
            },
        });
        let text = rendered(&gateway);
        assert!(
            text.contains(
                "forwarding: 4 flag(s) wanted, 4 kept by the agent, found reset 2 time(s), last 60 s ago\n"
            ),
            "{text}"
        );
        let broken = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "forwarding": {
                "wanted": flags, "kept": [], "refused": "net.ipv6.conf.hpk0.force_forwarding",
                "faults": ["forwarding flag net.ipv4.conf.hpk0.forwarding: writing x: \u{1b}[31m"],
                "resets": 0, "last_reset_at": null,
            },
        });
        let text = rendered(&broken);
        assert!(
            text.contains("forwarding: 4 flag(s) wanted, 0 kept by the agent\n"),
            "{text}"
        );
        assert!(
            text.contains("  refused: the kernel has no net.ipv6.conf.hpk0.force_forwarding (Linux 6.17)"),
            "{text}"
        );
        assert!(
            text.contains("  fault: forwarding flag net.ipv4.conf.hpk0.forwarding"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "printed escaped: {text}");
        // A node that does not forward shows no line.
        let member = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "forwarding": { "wanted": [], "kept": [], "refused": null, "faults": [], "resets": 0 },
        });
        assert!(!rendered(&member).contains("forwarding"), "{}", rendered(&member));
    }

    #[test]
    fn the_rosters_origin_and_the_gossip_with_each_peer_are_shown() {
        let status = serde_json::json!({
            "now": 1000,
            "node": { "initialised": true, "name": "box", "node_id": 3 },
            "roster": { "serial": 5, "from": { "source": "peer", "node_id": 1, "via": "sync", "at": 990 } },
            "gossip": {
                "in_band": { "address": null, "error": "address in use", "holder": "uid 1001" },
                "sync": { "address": null, "error": "address in use", "holder": "uid 1000",
                          "sessions_in": 0, "sessions_out": 1 },
                "peers": [{ "node_id": 1, "name": "hub", "live": true,
                            "head_sent_at": 940, "head_sent_serial": 4, "head_received_at": 989, "serial": 5,
                            "syncs_out": 1, "syncs_in": 0, "last_sync_at": 995, "last_sync_dir": "out",
                            "last_sync_rosters": 1, "last_sync_records": 2, "last_sync_refused": 0,
                            "last_sync_error": null }],
                "counters": { "ignored": 2, "rejected": 1, "unhandled": 0, "streams_refused": 0 },
            },
        });
        let text = rendered(&status);
        for line in [
            "  from peer node 1 over sync, 10 s ago\n",
            "gossip: in-band not bound (address in use), sync not bound (address in use) (0 session(s) in, 1 \
             out)\n",
            "  the in-band port is held by uid 1001: no gossip on this node\n",
            "  the sync port is held by uid 1000\n",
            "  hub (node 1): live; head sent roster 4 60 s ago, received roster 5 11 s ago; syncs 1 out, 0 \
             in\n",
            "    last sync out 5 s ago: 1 roster(s), 2 record(s), 0 refused\n",
            "  dropped: 2 datagram(s) not from a member's port 8766, 1 malformed, 0 not handled yet; 0 sync \
             stream(s) refused\n",
        ] {
            assert!(text.contains(line), "{line:?} in:\n{text}");
        }
        // An agent that binds nothing and knows no peer says nothing of gossip.
        let quiet = serde_json::json!({
            "now": 1000,
            "node": { "initialised": true },
            "gossip": {
                "in_band": { "address": null, "error": null },
                "sync": { "address": null, "error": null },
                "peers": [],
            },
        });
        assert!(!rendered(&quiet).contains("gossip"), "{}", rendered(&quiet));
    }

    #[test]
    fn open_invites_and_an_enrolment_are_shown() {
        let hub = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "invites": [
                { "name": "box2", "node_id": 2, "not_after": 1_900 },
                { "name": "old", "node_id": 3, "not_after": 900 },
            ],
            "enrolment": null,
        });
        let text = rendered(&hub);
        assert!(
            text.contains("open invites:\n  box2 (node 2): lapses at 1900, in 900 s\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "lapsed invites, which hold their names: old (node 3); hopak admin revoke <name> withdraws \
                 one\n"
            ),
            "{text}"
        );
        assert!(!text.contains("enrolment"), "{text}");

        let newcomer = serde_json::json!({
            "node": { "initialised": false, "identity": "Ed25519:AB" }, "now": 1_000,
            "enrolment": {
                "state": "waiting_for_confirmation", "node_id": 2, "coordinator": 1, "not_after": 1_600,
                "fingerprint": "ABCD EFGH IJKL MNOP QRST UVWX YZ", "key_in_use": "invite", "seed_held": true,
                "last_error": null, "since": 990,
            },
        });
        let text = rendered(&newcomer);
        assert!(
            text.contains(
                "enrolment: waiting_for_confirmation for 10 s: node 2, coordinator node 1, key in use: \
                 invite, seed held: true, invite lapses at 1600, in 600 s\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  enrolment fingerprint: ABCD EFGH IJKL MNOP QRST UVWX YZ\n"),
            "{text}"
        );
        assert!(!text.contains("last error"), "{text}");
        let none = serde_json::json!({ "node": { "initialised": true }, "now": 1, "invites": [] });
        assert!(rendered(&none).contains("open invites: none\n"));
        // An agent that sends no list: the invite peers of its netmap.
        let peers = serde_json::json!({
            "node": { "initialised": true }, "now": 1,
            "netmap": { "peers": [
                { "kind": "member", "node_id": 1 }, { "kind": "invite", "node_id": 2 },
                { "kind": "invite", "node_id": 5 },
            ] },
        });
        assert!(
            rendered(&peers).contains("open invites: node 2, node 5 (this agent's status names no names"),
            "{}",
            rendered(&peers)
        );
        let quiet = serde_json::json!({ "node": { "initialised": true }, "now": 1 });
        assert!(!rendered(&quiet).contains("invites"), "{}", rendered(&quiet));
    }

    /// The hub (node 1) of a mesh with two devices, as an agent that drives devices sends it, with `exit`
    /// and the devices' `exit` grants as given. `phone` is a device of the hub, `tablet` of `vps` (node 6).
    fn hub(exit: &Value, phone_exit: &Value, tablet_exit: &Value) -> Value {
        serde_json::json!({
            "now": 1_000,
            "node": {
                "initialised": true, "name": "hub", "node_id": 1, "roles": "member,gateway",
                "mesh_id": "00AA", "roles_bits": 15,
            },
            "roster": {
                "serial": 4, "members": 2, "spokes": 2, "mesh4": "100.80.7.0/24", "mtu": 1280,
                "equivocation": null, "from": { "source": "command line", "node_id": null, "at": 990 },
            },
            "invites": [],
            "coordinator": { "connected": true, "transport": "unix", "roster_serial": 4, "heads_at": 1_000 },
            "cache": {
                "state": "written", "generation": "cache.bin", "serial": 4, "written_at": 990,
                "previous_kept": true, "at_start": "restored",
            },
            "netmap": { "built": true, "error": null },
            "apply_error": null,
            "forwarding": {
                "wanted": ["net.ipv4.conf.hpk0.forwarding"], "kept": ["net.ipv4.conf.hpk0.forwarding"],
                "refused": null, "faults": [], "resets": 0, "last_reset_at": null,
            },
            "exit": exit,
            "devices": [{ "device": "hpk-gw0", "peers": [{
                "kind": "spoke", "name": "phone", "node_id": 20, "endpoint": "203.0.113.7:4500",
                "handshake_age_s": 12, "rx_bytes": 100, "tx_bytes": 200, "gateway_visible": true,
            }] }],
            "spokes": [
                {
                    "node_id": 20, "name": "phone", "gateway": 1, "gateway_name": "hub", "days_left": 170,
                    "expiry_soon": false, "never_expires": false, "renewals": 0, "standing": "active",
                    "psk_held": true, "installed": true, "exit": phone_exit,
                },
                {
                    "node_id": 22, "name": "tablet", "gateway": 6, "gateway_name": "vps", "days_left": 5,
                    "expiry_soon": true, "never_expires": false, "renewals": 2, "standing": "active",
                    "psk_held": false, "installed": false, "exit": tablet_exit,
                },
            ],
            "refused": 0,
        })
    }

    /// What `device ls` prints of [`hub`] without an exit, as it was before the internet exit (row 138), but
    /// for the tablet, a device of another gateway, which names it since the split flow (row 163).
    const DEVICES_WITHOUT_AN_EXIT: &str = concat!(
        "devices:\n",
        "  phone (node 20): active, 170 day(s) left, renewed 0 time(s), preshared key held: yes, on this \
         hub: yes\n",
        "  tablet (node 22): active, 5 day(s) left: renew it with hopak admin device renew tablet, renewed \
         2 time(s), connects through vps, which holds its preshared key\n",
    );

    /// The text of [`hub`] above its devices, which the exit leaves alone.
    const HUB_ABOVE_THE_DEVICES: &str = concat!(
        "node: hub (node 1), roles member,gateway, mesh 00AA\n",
        "roster: version 4, 2 member(s), 2 device(s), mesh4 100.80.7.0/24, MTU 1280\n",
        "  from command line, 10 s ago\n",
        "open invites: none\n",
        "coordinator: connected over unix, holds roster 4\n",
        "cache: written 10 s ago: roster 4 in cache.bin, previous generation kept (at start: restored)\n",
        "forwarding: 1 flag(s) wanted, 1 kept by the agent\n",
    );

    /// The interfaces of [`hub`], printed after the exit's lines and before the devices.
    const HUB_INTERFACES: &str = concat!(
        "hpk-gw0: 1 peer(s)\n",
        "  device phone (node 20): endpoint 203.0.113.7:4500, handshake 12 s ago, rx 100 tx 200, \
         gateway-visible\n",
    );

    /// `device ls` of a status document.
    fn listed(status: &Value) -> String {
        let mut out = Vec::new();
        spokes(status, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// A gateway's own device whose preshared key is missing says what to do, a device of another gateway
    /// names it, and the devices prepared here and waiting are listed with their time left, in minutes
    /// rounded up, and nothing of a key but the public one (DESIGN.md section 9.1, shape 2).
    #[test]
    fn a_missing_key_and_the_devices_waiting_to_be_signed_are_shown_in_plain_words() {
        let mut status = hub(&Value::Null, &Value::Null, &Value::Null);
        status["spokes"][1]["gateway"] = serde_json::json!(1);
        status["prepared"] = serde_json::json!([
            { "name": "phone-b2", "key": "S0VZ", "prepared_at": 990, "state": "waiting", "expires_in_s": 61 },
            { "name": "gone-one", "key": "R09O", "prepared_at": 900, "state": "gone", "expires_in_s": null },
        ]);
        let text = listed(&status);
        assert!(
            text.contains(
                "preshared key held: no, on this hub: no (its preshared key is not here, so it cannot \
                 connect: remove it with sudo hopak admin device rm tablet on the computer with the \
                 authority key, and add it again)\n"
            ),
            "{text}"
        );
        assert!(
            text.ends_with(
                "waiting to be signed: run the line hopak device prepare printed on the computer with the \
                 authority key\n  phone-b2 (public key S0VZ): forgotten in 2 min unless it is signed\n"
            ),
            "{text}"
        );
        assert!(!text.contains("gone-one"), "{text}");
        // Without devices, the waiting ones still show.
        status["spokes"] = serde_json::json!([]);
        let text = listed(&status);
        assert!(
            text.starts_with("devices: none") && text.contains("phone-b2"),
            "{text}"
        );
    }

    /// [`hub`] as an agent from before the internet exit sends it: no `exit` object and no grants.
    fn older_hub() -> Value {
        let mut status = hub(&Value::Null, &Value::Null, &Value::Null);
        let object = status.as_object_mut().unwrap();
        object.remove("exit").unwrap();
        for spoke in object["spokes"].as_array_mut().unwrap() {
            spoke.as_object_mut().unwrap().remove("exit").unwrap();
        }
        status
    }

    /// Without an exit device the text of `status` and `device ls` is the one from before the internet exit,
    /// byte for byte: from an agent that predates it, one without devices and one that drives them.
    #[test]
    fn without_an_exit_device_the_text_is_unchanged_byte_for_byte() {
        let without_flags = serde_json::json!({
            "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null, "flags": null,
        });
        let idle = serde_json::json!({
            "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null,
            "flags": { "owned": [], "found_on": [], "faults": [], "resets": 0, "exit_table": false },
        });
        // An agent that found a flag reset while an exit stood, which has ended since.
        let ended = serde_json::json!({
            "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null,
            "flags": { "owned": [], "found_on": [], "faults": [], "resets": 3, "exit_table": false },
        });
        let no = Value::Bool(false);
        let whole = format!("{HUB_ABOVE_THE_DEVICES}{HUB_INTERFACES}{DEVICES_WITHOUT_AN_EXIT}");
        for status in [
            older_hub(),
            hub(&without_flags, &no, &no),
            hub(&idle, &no, &no),
            hub(&ended, &no, &no),
        ] {
            assert_eq!(rendered(&status), whole, "{status}");
            assert_eq!(listed(&status), DEVICES_WITHOUT_AN_EXIT, "{status}");
        }
    }

    /// The `exit` object of [`hub`] with the phone as its exit device, going out through `uplinks`, with the
    /// agent's flags as given.
    fn phone_exit(uplinks: &Value, flags: &Value) -> Value {
        serde_json::json!({
            "spokes": [{ "node_id": 20, "name": "phone", "v4": "100.80.7.20", "v6": "fd63:dcd:2966::14" }],
            "uplinks": uplinks, "uplinks_from": "read", "uplinks_error": null, "flags": flags,
        })
    }

    /// The flags of an agent that drives devices.
    fn flags(owned: &[&str], found_on: &[&str], exit_table: bool) -> Value {
        serde_json::json!({
            "owned": owned, "found_on": found_on, "faults": [], "resets": 0, "exit_table": exit_table,
        })
    }

    /// The hub's text with the phone's exit through an uplink whose flag the agent set: the exit's lines
    /// between the forwarding and the interfaces, and each device with the grant marked with its gateway,
    /// "here" for the hub's own. Nothing else changes.
    #[test]
    fn mesh_names_say_where_they_are_answered_and_whether_this_computer_asks() {
        let status = |dns: Value| {
            let mut out = Vec::new();
            render(
                &serde_json::json!({ "node": { "initialised": true }, "dns": dns }),
                &mut out,
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = status(serde_json::json!({
            "suffix": "mesh.internal",
            "listen": ["100.80.7.1:53", "[fd5e:1c2b:3a49::1]:53"],
            "bind_errors": [],
            "resolver": { "state": "set" },
        }));
        assert!(
            text.contains(
                "mesh names: <name>.mesh.internal, answered on 100.80.7.1:53, [fd5e:1c2b:3a49::1]:53; \
                 systemd-resolved asks the agent for them\n"
            ),
            "{text}"
        );
        let text = status(serde_json::json!({
            "suffix": "mesh.internal",
            "listen": [],
            "bind_errors": [{ "address": "100.80.7.1:53", "error": "Address in use" }],
            "resolver": { "state": "absent" },
        }));
        assert!(text.contains("not answered yet; no systemd-resolved"), "{text}");
        assert!(
            text.contains("  not answered on 100.80.7.1:53: Address in use\n"),
            "{text}"
        );
        assert!(!status(serde_json::json!({ "suffix": null })).contains("mesh names"));
    }

    #[test]
    fn the_hub_shows_its_exit_devices_their_uplink_its_flag_and_the_exit_table() {
        let yes = Value::Bool(true);
        let status = hub(
            &phone_exit(&serde_json::json!(["eth0"]), &flags(&["eth0"], &[], true)),
            &yes,
            &yes,
        );
        let devices = concat!(
            "devices:\n",
            "  phone (node 20): active, 170 day(s) left, renewed 0 time(s), preshared key held: yes, on this \
             hub: yes, internet through here\n",
            "  tablet (node 22): active, 5 day(s) left: renew it with hopak admin device renew tablet, \
             renewed 2 time(s), connects through vps, which holds its preshared key, internet through vps\n",
        );
        let exit = concat!(
            "internet exit: 1 device(s) through eth0\n",
            "  uplink eth0: forwarding flag set by the agent, which clears it when the exit ends\n",
            "  table inet hopak-exit: loaded\n",
        );
        assert_eq!(
            rendered(&status),
            format!("{HUB_ABOVE_THE_DEVICES}{exit}{HUB_INTERFACES}{devices}")
        );
        assert_eq!(listed(&status), devices);
    }

    /// The roster lists every device on every node, and only its gateway forwards for it: elsewhere a device
    /// with the grant names its gateway, never "here", and a node without exit devices prints no exit lines.
    #[test]
    fn a_device_with_the_exit_names_its_gateway_on_every_other_node() {
        let yes = Value::Bool(true);
        let no = Value::Bool(false);
        let mut status = hub(
            &serde_json::json!({
                "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null, "flags": null,
            }),
            &yes,
            &no,
        );
        status["node"]["node_id"] = serde_json::json!(3);
        status["node"]["name"] = serde_json::json!("box");
        let text = rendered(&status);
        assert!(
            text.contains("connects through hub, which holds its preshared key, internet through hub\n"),
            "{text}"
        );
        assert!(
            text.contains("connects through vps, which holds its preshared key\n"),
            "the tablet has no grant: {text}"
        );
        assert!(!text.contains("here"), "{text}");
        assert!(!text.contains("internet exit"), "{text}");
        assert_eq!(listed(&status).matches("internet through").count(), 1);

        // Without the gateway's name, its node; without this node's id or the gateway's, never "here".
        status["spokes"][0]["gateway_name"] = Value::Null;
        assert!(
            listed(&status).contains(", internet through node 1\n"),
            "{}",
            listed(&status)
        );
        status["node"]["node_id"] = Value::Null;
        status["spokes"][0]["gateway"] = Value::Null;
        assert!(
            listed(&status).contains(", internet through node -\n"),
            "{}",
            listed(&status)
        );
        // A name from the roster is printed escaped.
        status["spokes"][0]["gateway_name"] = serde_json::json!("vps\n  forged (node 9): x");
        assert!(
            listed(&status).contains(", internet through vps\\n  forged"),
            "{}",
            listed(&status)
        );
        assert_eq!(listed(&status).lines().count(), 3, "{}", listed(&status));
    }

    /// An uplink flag found on, the uplinks before any read, a host without an IPv4 default route, a failed
    /// read with the names of the one before, an agent without devices and given uplinks.
    #[test]
    fn the_exit_says_where_its_uplinks_and_flags_stand() {
        let yes = Value::Bool(true);
        let exit_lines = |exit: &Value| {
            let text = rendered(&hub(exit, &yes, &yes));
            let lines: Vec<String> = text
                .lines()
                .skip_while(|line| !line.starts_with("internet exit"))
                .take_while(|line| !line.starts_with("hpk-gw0:"))
                .map(str::to_owned)
                .collect();
            lines
        };
        let eth0 = serde_json::json!(["eth0"]);
        assert_eq!(
            exit_lines(&phone_exit(&eth0, &flags(&[], &["eth0"], false))),
            [
                "internet exit: 1 device(s) through eth0",
                "  uplink eth0: forwarding flag found on, which the agent leaves on",
                "  table inet hopak-exit: not needed: the agent owns no uplink flag",
            ]
        );
        assert_eq!(
            exit_lines(&phone_exit(&serde_json::json!([]), &flags(&[], &[], false))),
            [
                "internet exit: 1 device(s), but no IPv4 default route: they reach only the mesh",
                "  table inet hopak-exit: not needed: the agent owns no uplink flag",
            ]
        );
        // Neither: a kernel that refuses the gateway's flags, a suspension while no table of the agent's
        // stands, or a fault; the status does not say how the flag reads, `doctor` does.
        assert_eq!(
            exit_lines(&phone_exit(&eth0, &flags(&[], &[], false))),
            [
                "internet exit: 1 device(s) through eth0",
                "  uplink eth0: forwarding flag neither set by the agent nor found on; sudo hopak doctor \
                 reads it",
                "  table inet hopak-exit: not needed: the agent owns no uplink flag",
            ]
        );
        let mut failed = phone_exit(&Value::Null, &flags(&[], &[], false));
        failed["uplinks_error"] = serde_json::json!("reading the routes: \u{1b}[31mrefused");
        assert_eq!(
            exit_lines(&failed),
            [
                "internet exit: 1 device(s), through uplinks not known yet",
                "  reading the default route failed: reading the routes: \\u{1b}[31mrefused",
                "  table inet hopak-exit: not needed: the agent owns no uplink flag",
            ]
        );
        failed["uplinks"] = eth0;
        assert_eq!(
            exit_lines(&failed)[..2],
            [
                "internet exit: 1 device(s) through eth0",
                "  reading the default route failed: reading the routes: \\u{1b}[31mrefused",
            ]
        );
        // An agent without devices keeps no flag and was given its uplinks, if any.
        let mut given = phone_exit(&serde_json::json!(["eth0", "wlan0"]), &Value::Null);
        given["uplinks_from"] = serde_json::json!("given");
        assert_eq!(
            exit_lines(&given),
            ["internet exit: 1 device(s) through eth0, wlan0 (as given, not read)"]
        );
        assert_eq!(
            exit_lines(&phone_exit(&Value::Null, &Value::Null)),
            ["internet exit: 1 device(s), through uplinks not known yet"]
        );
    }

    /// After the route moved, or once the last exit device is gone, the agent clears what it owns at its next
    /// apply; until then, and while that fails, the status shows what it still holds, with the faults and
    /// resets.
    #[test]
    fn what_the_agent_still_holds_for_an_exit_and_its_faults_are_shown() {
        let yes = Value::Bool(true);
        let mut moved = phone_exit(
            &serde_json::json!(["wlan0"]),
            &flags(&["eth0", "wlan0"], &[], true),
        );
        moved["flags"]["resets"] = serde_json::json!(2);
        let text = rendered(&hub(&moved, &yes, &yes));
        for line in [
            "internet exit: 1 device(s) through wlan0\n",
            "  uplink eth0: forwarding flag set by the agent, which clears it when the exit ends; no longer \
             an uplink\n",
            "  uplink wlan0: forwarding flag set by the agent, which clears it when the exit ends\n",
            "  table inet hopak-exit: loaded\n",
            "  the agent found a flag it owns reset 2 time(s) since it started, and set it again\n",
        ] {
            assert!(text.contains(line), "{line:?} in:\n{text}");
        }

        let no = Value::Bool(false);
        let ended = serde_json::json!({
            "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null,
            "flags": {
                "owned": ["eth0"], "found_on": [], "resets": 0, "exit_table": true,
                "faults": ["uplink eth0: writing /proc/sys/net/ipv4/conf/eth0/forwarding:\n\u{1b}[8m"],
            },
        });
        let text = rendered(&hub(&ended, &no, &no));
        assert!(
            text.contains(concat!(
                "internet exit: no device here\n",
                "  uplink eth0: forwarding flag set by the agent, which clears it when the exit ends\n",
                "  table inet hopak-exit: loaded\n",
                "  fault: uplink eth0: writing /proc/sys/net/ipv4/conf/eth0/forwarding:\\n\\u{1b}[8m\n",
            )),
            "{text}"
        );
        // A table that outlived the flags, and a fault alone, are shown as well.
        let table = serde_json::json!({
            "spokes": [],
            "flags": { "owned": [], "found_on": [], "faults": [], "resets": 0, "exit_table": true },
        });
        assert!(
            rendered(&hub(&table, &no, &no)).contains(
                "internet exit: no device here\n  table inet hopak-exit: loaded, although the agent owns \
                 no uplink flag\n"
            ),
            "{}",
            rendered(&hub(&table, &no, &no))
        );
        let fault = serde_json::json!({
            "spokes": [], "flags": { "owned": [], "found_on": [], "faults": ["no record"], "resets": 0 },
        });
        assert!(
            rendered(&hub(&fault, &no, &no)).contains(
                "internet exit: no device here\n  table inet hopak-exit: not needed: the agent owns no \
                 uplink flag\n  fault: no record\n"
            ),
            "{}",
            rendered(&hub(&fault, &no, &no))
        );
    }

    #[test]
    fn quinn_primary_and_kernel_fallback_tunnel_settings_are_rendered() {
        let mut doc = serde_json::json!({
            "tunnel": {
                "backend": "kernel",
                "cert_mode": "self-issued",
                "pq_kem": "x25519-mlkem768",
                "pq_sig": "mldsa87",
                "congestion": "unconstrained",
            }
        });
        let mut buf = Vec::new();
        tunnel(&doc, &mut buf).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "tunnel: kernel (wireguard fallback)\n"
        );

        let mut buf = Vec::new();
        doc["tunnel"]["backend"] = serde_json::json!("quinn");
        doc["tunnel"]["cert_mode"] = serde_json::json!("owner-ca");
        doc["tunnel"]["pq_kem"] = serde_json::json!("mlkem1024");
        tunnel(&doc, &mut buf).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "tunnel: quinn (cert-mode owner-ca, kem mlkem1024, sig mldsa87, cc unconstrained)\n"
        );
    }

    #[test]
    fn freshness_and_paths_are_rendered_cleanly_and_escaped() {
        let doc = serde_json::json!({
            "now": 2_000,
            "node": { "initialised": true, "name": "hub", "node_id": 1, "roles": "relay", "mesh_id": "aa" },
            "freshness": {
                "state": "stale",
                "verdict": "cut_down",
                "stale": true,
                "cut_down": true,
                "mode": "enforce",
                "as_of": 1_000,
                "fresh_until": 1_900,
                "witnesses": 1,
                "quorum": 2,
                "is_witness": true,
                "own_statement_at": 1_970,
            },
            "paths": {
                "epoch": 3,
                "candidates": [{ "class": "Local", "addr": "192.0.2.1:51821" }],
                "peers": [
                    {
                        "node_id": 2,
                        "name": "box2",
                        "state": "direct",
                        "detail": "static",
                        "relay": null,
                        "round": null,
                    },
                    {
                        "node_id": 3,
                        "name": "box3",
                        "state": "probing",
                        "detail": "probing",
                        "relay": 1,
                        "round": 4,
                    },
                ],
            },
            "devices": [{
                "device": "hpk0",
                "peers": [{
                    "kind": "member",
                    "name": "box3",
                    "node_id": 3,
                    "endpoint": "198.51.100.3:51821",
                    "handshake_age_s": 5,
                    "rx_bytes": 100,
                    "tx_bytes": 200,
                    "gateway_visible": false,
                    "path": "relayed",
                    "relay": 1,
                }],
            }],
        });
        let out = rendered(&doc);
        for expected in [
            "freshness: stale (mode enforce, cut down to relays and coordinator, 1/2 witness(es), \
             expired 100 s ago); witness (signed 30 s ago)\n",
            "paths: epoch 3, 1 candidate(s), 2 peer(s)\n",
            "  box2 (node 2): direct (static)\n",
            "  box3 (node 3): probing via node 1 round 4\n",
            "  member box3 (node 3): endpoint 198.51.100.3:51821, handshake 5 s ago, rx 100 tx 200, \
             path relayed via node 1\n",
        ] {
            assert!(out.contains(expected), "{expected:?} missing from:\n{out}");
        }
    }

    #[test]
    fn defense_section_renders_when_present_and_is_omitted_when_absent() {
        let base = serde_json::json!({
            "now": 2_000,
            "node": { "initialised": true, "name": "hub", "node_id": 1, "roles": "coordinator,gateway", "mesh_id": "AA" },
            "roster": { "serial": 1, "members": 1, "spokes": 0, "mesh4": "100.80.7.0/24", "mtu": 1280 },
            "coordinator": { "connected": true },
            "cache": { "state": "loaded" },
        });
        let without = rendered(&base);
        assert!(!without.contains("defense:"), "{without}");

        let mut with_defense = base.clone();
        with_defense["defense"] = serde_json::json!({
            "mode": "enforce",
            "notrack": "auto",
            "active_bans": 2,
            "flood_ports": [51821],
            "tracked_sources": 9,
            "total_drops": 412,
        });
        let text = rendered(&with_defense);
        assert!(
            text.contains(
                "defense: enforce [FLOOD MODE: 51821] (notrack auto), 2 active ban(s), 9 tracked source(s), 412 dropped\n"
            ),
            "{text}"
        );

        let mut with_escape = base;
        with_escape["defense"] = serde_json::json!({
            "mode": "monitor\x1b[31m\nfake",
            "notrack_effective": [51820, 51821],
            "nflog_active": false,
            "active_bans_v4": 1,
            "active_bans_v6": 2,
            "active_bans_v6_net": 0,
            "dropped_total": 7,
        });
        let escaped = rendered(&with_escape);
        assert!(!escaped.contains('\x1b'), "escape sequence leaked:\n{escaped}");
        assert!(
            escaped.contains(
                "defense: monitor\\u{1b}[31m\\nfake (notrack 51820, 51821), nflog inactive, 3 active ban(s) (v4 1, v6 2, v6/64 0), 7 dropped\n"
            ),
            "{escaped}"
        );
    }

    #[test]
    fn spv_section_renders_local_peers_and_rejections_with_remediation_hints() {
        let doc = serde_json::json!({
            "now": 2_000,
            "node": { "initialised": true, "name": "hub", "node_id": 1, "roles": "coordinator,gateway", "mesh_id": "AA" },
            "roster": { "serial": 1, "members": 2, "spokes": 0, "mesh4": "100.80.7.0/24", "mtu": 1280 },
            "coordinator": { "connected": true },
            "cache": { "state": "loaded" },
            "spv": {
                "cert_mode": "owner-ca",
                "three_tier": true,
                "policy": {
                    "require_posture_claims": true,
                    "require_hardware_rot": true,
                    "require_attestation": false,
                    "allowed_rots": ["tpm2", "secure-enclave"],
                    "min_os": "ios>=18.0.0",
                },
                "local": {
                    "os": "linux:6.12.4",
                    "rot": "software",
                    "attestation": "self-reported",
                    "host_tpm": true,
                },
                "peers": [
                    {
                        "peer": "A1B2C3D4",
                        "rot": "secure-enclave",
                        "os": "ios:18.2.0",
                        "attestation": "hardware-attested",
                        "epoch": 2,
                        "roles": ["spoke"],
                    }
                ],
                "rejections": [
                    {
                        "peer": "DEADBEEF",
                        "violation": "peer lacks a hardware Root of Trust (reported: software)",
                        "rot": "software",
                        "os": "linux:6.6.0",
                        "at": 1_940,
                    }
                ],
            },
        });
        let out = rendered(&doc);
        assert!(
            out.contains(
                "spv: policy hardware-rot, allowed-rots tpm2,secure-enclave, min-os ios>=18.0.0; \
                 local linux:6.12.4 (rot software, self-reported, host-tpm yes)\n"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "  peer A1B2C3D4: rot secure-enclave, os ios:18.2.0, hardware-attested, epoch 2, roles spoke\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("peer DEADBEEF (60 s ago): peer lacks a hardware Root of Trust")
                && out.contains("--spv-preset permissive"),
            "{out}"
        );
    }
}
