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
    let coord = &status["coordinator"];
    if coord["connected"] == Value::Bool(true) {
        writeln!(
            out,
            "coordinator: connected, holds roster {}",
            text(&coord["roster_serial"])
        )?;
    } else {
        writeln!(out, "coordinator: not connected ({})", text(&coord["last_error"]))?;
    }
    let cache = &status["cache"];
    writeln!(out, "cache: {}", text(&cache["state"]))?;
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
