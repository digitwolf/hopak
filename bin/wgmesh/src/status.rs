//! `wgmesh status [--json]` and `wgmesh admin spoke ls` (DESIGN.md sections 9.3 and 15.5): the agent's status
//! document, as it is or as text.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use serde_json::Value;
use wgmesh_proto::wire::{self, local_reply::Reply, local_request::Req};
use wgmeshd::LocalClient;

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

/// A field's text, or `-`.
fn text(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The status as text: the node, its roster, the coordinator, the cache, the peers and the spokes.
pub fn render(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let node = &status["node"];
    if node["initialised"] != Value::Bool(true) {
        writeln!(
            out,
            "node: no mesh yet (run wgmesh admin init); identity {}",
            text(&node["identity"])
        )?;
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
            "roster: serial {}, {} member(s), {} spoke(s), mesh4 {}, MTU {}",
            text(&roster["serial"]),
            text(&roster["members"]),
            text(&roster["spokes"]),
            text(&roster["mesh4"]),
            text(&roster["mtu"])
        )?;
        if !roster["equivocation"].is_null() {
            writeln!(out, "ALARM: equivocation: {}", text(&roster["equivocation"]))?;
        }
    }
    let now = status["now"].as_u64().unwrap_or(0);
    coordinator(&status["coordinator"], now, out)?;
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
        writeln!(out, "devices: {}", text(&status["apply_error"]))?;
    }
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
                text(&peer["kind"]),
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

/// Seconds from `at` to `now`, if `at` is a time.
fn age(at: &Value, now: u64) -> Option<u64> {
    at.as_u64().map(|at| now.saturating_sub(at))
}

/// The coordinator's line: whether the agent's stream is open and the roster the coordinator holds.
fn coordinator(coord: &Value, now: u64, out: &mut impl Write) -> anyhow::Result<()> {
    if coord["connected"] == Value::Bool(true) {
        // The agent asks the coordinator for its heads before it answers; an older answer says how old.
        let stale = age(&coord["heads_at"], now)
            .filter(|secs| *secs > STALE_HEADS_S)
            .map_or_else(String::new, |secs| format!(" (its answer of {secs} s ago)"));
        writeln!(
            out,
            "coordinator: connected, holds roster {}{stale}",
            text(&coord["roster_serial"])
        )?;
    } else {
        writeln!(out, "coordinator: not connected ({})", text(&coord["last_error"]))?;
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

/// The spokes: name, node, standing, expiry and renewals; those near expiry or never expiring are flagged.
pub fn spokes(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let spokes = status["spokes"].as_array().map_or(&[][..], Vec::as_slice);
    if spokes.is_empty() {
        writeln!(out, "spokes: none")?;
        return Ok(());
    }
    writeln!(out, "spokes:")?;
    for spoke in spokes {
        let expiry = if spoke["never_expires"] == Value::Bool(true) {
            "never expires (flagged)".to_owned()
        } else if spoke["expiry_soon"] == Value::Bool(true) {
            format!("{} day(s) left: renew it", text(&spoke["days_left"]))
        } else {
            format!("{} day(s) left", text(&spoke["days_left"]))
        };
        writeln!(
            out,
            "  {} (node {}): {}, {expiry}, renewed {} time(s), key held: {}, installed: {}",
            text(&spoke["name"]),
            text(&spoke["node_id"]),
            text(&spoke["standing"]),
            text(&spoke["renewals"]),
            text(&spoke["psk_held"]),
            text(&spoke["installed"])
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
}
