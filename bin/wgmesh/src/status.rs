//! `wgmesh status [--json]` and `wgmesh admin spoke ls` (DESIGN.md sections 3.4, 9.3 and 15.5): the agent's
//! status document, as it is or as text.
//!
//! The JSON is the agent's document and is printed as it is. The text reads what it knows of it and shows
//! `-` for a field that is missing, so that an agent of another version still gets a status: the open
//! invites from `invites` (a list of `{"name", "node_id", "not_after"}`, which an agent of this version
//! may not send yet), the enrolment of a joining node from `enrolment`, and the coordinator's stream with
//! its transport and, when there is none, the reason. Every string of the document is printed escaped
//! ([`printable`]): the coordinator's notices reach it, and the coordinator is trusted for availability
//! alone.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use serde_json::Value;
use wgmesh_proto::wire::{self, local_reply::Reply, local_request::Req};
use wgmeshd::LocalClient;

use crate::untrusted::printable;

/// The agent's status document.
pub async fn fetch(agent_socket: &Path) -> anyhow::Result<Value> {
    let mut agent = LocalClient::connect(agent_socket)
        .await
        .context("the local agent is not reachable")?;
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
            "node: no mesh yet (run wgmesh admin init, or wgmesh join); identity {}",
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
    invites(status, now, out)?;
    coordinator(&status["coordinator"], now, out)?;
    gossip(&status["gossip"], now, out)?;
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
    for device in status["devices"].as_array().into_iter().flatten() {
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
            writeln!(
                out,
                "  {} {} (node {}): endpoint {}, handshake {} s ago, rx {} tx {}{visible}",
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
    spokes(status, out)?;
    let refused = status["refused"].as_u64().unwrap_or(0);
    if refused > 0 {
        writeln!(out, "refused signed objects since start: {refused}")?;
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
    let count = |key: &str| forwarding[key].as_array().map_or(0, Vec::len);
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
/// which hold their names until `wgmesh admin revoke` withdraws them. A document without an `invites` list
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
            "lapsed invites, which hold their names: {}; wgmesh admin revoke <name> withdraws one",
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
/// expiry or never expiring are flagged, with the command that renews them.
pub fn spokes(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let spokes = status["spokes"].as_array().map_or(&[][..], Vec::as_slice);
    if spokes.is_empty() {
        writeln!(
            out,
            "devices: none (add a phone, tablet or laptop: sudo wgmesh admin device add NAME)"
        )?;
        return Ok(());
    }
    writeln!(out, "devices:")?;
    let yes_no = |value: &Value| if *value == Value::Bool(true) { "yes" } else { "no" };
    for spoke in spokes {
        let name = text(&spoke["name"]);
        let expiry = if spoke["never_expires"] == Value::Bool(true) {
            format!("never expires: give it one with wgmesh admin device renew {name} --expires 180d")
        } else if spoke["expiry_soon"] == Value::Bool(true) {
            format!(
                "{} day(s) left: renew it with wgmesh admin device renew {name}",
                text(&spoke["days_left"])
            )
        } else if spoke["days_left"].is_null() {
            format!("expired: renew it with wgmesh admin device renew {name}")
        } else {
            format!("{} day(s) left", text(&spoke["days_left"]))
        };
        let standing = match spoke["standing"].as_str() {
            Some("lapsed") => "expired".to_owned(),
            _ => text(&spoke["standing"]),
        };
        writeln!(
            out,
            "  {name} (node {}): {standing}, {expiry}, renewed {} time(s), preshared key held: {}, on this \
             hub: {}",
            text(&spoke["node_id"]),
            text(&spoke["renewals"]),
            yes_no(&spoke["psk_held"]),
            yes_no(&spoke["installed"])
        )?;
    }
    Ok(())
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
        let forged = "x\nwgm1.AAAA\x1b[8m";
        let status = serde_json::json!({
            "node": { "initialised": true }, "now": 1_000,
            "coordinator": { "connected": false, "transport": "tcp\r", "reason": forged },
            "enrolment": { "state": "enrolling", "last_error": forged },
            "apply_error": forged,
        });
        let text = rendered(&status);
        assert!(!text.contains('\x1b') && !text.contains('\r'), "{text:?}");
        assert!(!text.lines().any(|line| line.starts_with("wgm1.")), "{text}");
        assert!(
            text.contains("coordinator: no stream: x\\nwgm1.AAAA\\u{1b}[8m\n"),
            "{text}"
        );
        assert!(text.contains("  last error: x\\nwgm1.AAAA"), "{text}");
    }

    #[test]
    fn a_gateways_forwarding_flags_their_resets_a_refusal_and_faults_are_shown() {
        let flags = [
            "net.ipv4.conf.wgm0.forwarding",
            "net.ipv4.conf.wgm-gw0.forwarding",
            "net.ipv6.conf.wgm0.force_forwarding",
            "net.ipv6.conf.wgm-gw0.force_forwarding",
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
                "wanted": flags, "kept": [], "refused": "net.ipv6.conf.wgm0.force_forwarding",
                "faults": ["forwarding flag net.ipv4.conf.wgm0.forwarding: writing x: \u{1b}[31m"],
                "resets": 0, "last_reset_at": null,
            },
        });
        let text = rendered(&broken);
        assert!(
            text.contains("forwarding: 4 flag(s) wanted, 0 kept by the agent\n"),
            "{text}"
        );
        assert!(
            text.contains("  refused: the kernel has no net.ipv6.conf.wgm0.force_forwarding (Linux 6.17)"),
            "{text}"
        );
        assert!(
            text.contains("  fault: forwarding flag net.ipv4.conf.wgm0.forwarding"),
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
                "lapsed invites, which hold their names: old (node 3); wgmesh admin revoke <name> withdraws \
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
}
