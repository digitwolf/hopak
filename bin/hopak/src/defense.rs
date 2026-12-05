//! `hopak defense` (`designs/udp-port-defense-firewall.md` section 3.3): inspect and manage the
//! local agent's adaptive UDP port defense firewall over `agent.sock`.
//!
//! All untrusted text received from the agent (`Notice`, ban keys, origins, scopes, status fields)
//! passes through [`printable`] before being written to standard output. Ban list pages are bounded
//! to [`MAX_DEFENSE_BANS_PAGE`] on both request and display paths.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use hopak_proto::wire::{self, MAX_DEFENSE_BANS_PAGE, local_reply::Reply, local_request::Req};
use hopakd::LocalClient;
use serde_json::{Value, json};

use crate::args::{
    DefenseBanArgs, DefenseBansArgs, DefenseCommand, DefenseStatusArgs, DefenseUnbanArgs, Paths,
};
use crate::untrusted::printable;

/// Maximum page size as `u32` for `wire::DefenseBans::limit` (pinned to [`MAX_DEFENSE_BANS_PAGE`]).
const MAX_BANS_LIMIT: u32 = 256;

const _: () = assert!(MAX_BANS_LIMIT as usize == MAX_DEFENSE_BANS_PAGE);

/// Parsed view of the agent's `defense` status JSON object, tolerant of schema evolution across
/// daemon versions (`designs/udp-port-defense-firewall.md` section 3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefenseView {
    /// Enforcement posture (`enforce`, `monitor`, `off`), escaped.
    pub mode: String,
    /// Configured or effective `notrack` posture, escaped.
    pub notrack: Option<String>,
    /// Active outer UDP tunnel ports reported by the daemon, if present.
    pub active_ports: Vec<u16>,
    /// Ports currently in Flood Mode.
    pub flood_ports: Vec<u16>,
    /// Total active bans across IPv4, IPv6, and IPv6 `/64`.
    pub active_bans: u64,
    /// Optional per-scope active ban counts `(v4, v6, v6_net)`.
    pub bans_by_scope: Option<(u64, u64, u64)>,
    /// Number of tracked offending sources, if reported.
    pub tracked_sources: Option<u64>,
    /// Number of Tier-1 known peer endpoints, if reported.
    pub known_peer_endpoints: Option<u64>,
    /// Cumulative dropped packets attributed to UDP defense.
    pub total_drops: u64,
    /// Cumulative bans issued, if reported.
    pub bans_issued: Option<u64>,
    /// Cumulative bans evicted due to capacity cap, if reported.
    pub bans_evicted: Option<u64>,
    /// Telemetry events dropped due to full bounded channels, if reported.
    pub telemetry_dropped: Option<u64>,
    /// Whether kernel `nflog` group 88 telemetry is active, if reported.
    pub nflog_active: Option<bool>,
}

impl DefenseView {
    /// Parses a `defense` JSON object; returns `None` when absent or not an object.
    pub(crate) fn parse(value: &Value) -> Option<Self> {
        if !value.is_object() {
            return None;
        }
        let mode = value
            .get("mode")
            .and_then(Value::as_str)
            .map_or_else(|| "-".to_owned(), |text| printable(text).into_owned());
        let notrack = parse_notrack(value.get("notrack").or_else(|| value.get("notrack_effective")));
        let active_ports = parse_ports(value.get("active_ports"));
        let flood_ports = parse_ports(value.get("flood_ports"));

        let v4 = value.get("active_bans_v4").and_then(Value::as_u64);
        let v6 = value.get("active_bans_v6").and_then(Value::as_u64);
        let v6_net = value.get("active_bans_v6_net").and_then(Value::as_u64);
        let bans_by_scope = if v4.is_some() || v6.is_some() || v6_net.is_some() {
            Some((v4.unwrap_or(0), v6.unwrap_or(0), v6_net.unwrap_or(0)))
        } else {
            None
        };
        let active_bans = value
            .get("active_bans")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                bans_by_scope
                    .map(|(a, b, c)| a.saturating_add(b).saturating_add(c))
                    .unwrap_or(0)
            });
        let total_drops = value
            .get("total_drops")
            .or_else(|| value.get("dropped_total"))
            .and_then(Value::as_u64)
            .unwrap_or(0);

        Some(Self {
            mode,
            notrack,
            active_ports,
            flood_ports,
            active_bans,
            bans_by_scope,
            tracked_sources: value.get("tracked_sources").and_then(Value::as_u64),
            known_peer_endpoints: value.get("known_peer_endpoints").and_then(Value::as_u64),
            total_drops,
            bans_issued: value.get("bans_issued").and_then(Value::as_u64),
            bans_evicted: value.get("bans_evicted").and_then(Value::as_u64),
            telemetry_dropped: value.get("telemetry_dropped").and_then(Value::as_u64),
            nflog_active: value.get("nflog_active").and_then(Value::as_bool),
        })
    }

    /// Comma-separated list of ports currently in Flood Mode, if any.
    pub(crate) fn flood_ports_label(&self) -> Option<String> {
        if self.flood_ports.is_empty() {
            return None;
        }
        let ports: Vec<String> = self.flood_ports.iter().map(u16::to_string).collect();
        Some(ports.join(", "))
    }
}

fn parse_ports(value: Option<&Value>) -> Vec<u16> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .filter_map(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .collect()
}

fn parse_notrack(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(printable(text).into_owned()),
        Value::Bool(enabled) => Some(if *enabled { "active" } else { "off" }.to_owned()),
        Value::Array(items) => {
            let ports: Vec<String> = items
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|port| u16::try_from(port).ok())
                .map(|port| port.to_string())
                .collect();
            if ports.is_empty() {
                Some("none".to_owned())
            } else {
                Some(ports.join(", "))
            }
        }
        Value::Null => None,
        other => Some(printable(&other.to_string()).into_owned()),
    }
}

/// Runs one `hopak defense` subcommand against the local agent socket.
pub async fn run(paths: &Paths, command: DefenseCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match command {
        DefenseCommand::Status(args) => status(&paths.agent_socket, args, out).await,
        DefenseCommand::Bans(args) => bans(&paths.agent_socket, args, out).await,
        DefenseCommand::Ban(args) => ban(&paths.agent_socket, &args, out).await,
        DefenseCommand::Unban(args) => unban(&paths.agent_socket, &args, out).await,
    }
}

/// Fetches the agent's defense status JSON via `Req::DefenseStatus`.
pub async fn fetch_status(agent_socket: &Path) -> anyhow::Result<Value> {
    let mut agent = LocalClient::connect(agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let reply = agent
        .request(&wire::LocalRequest::from(Req::DefenseStatus(
            wire::DefenseStatus {},
        )))
        .await
        .context("asking the local agent for UDP defense status")?;
    match reply.reply {
        Some(Reply::DefenseStatus(status)) => {
            serde_json::from_str(&status.json).context("the agent's defense status is no JSON")
        }
        Some(Reply::Notice(notice)) => {
            bail!("defense status refused: {}", printable(&notice.text))
        }
        _ => bail!("the local agent did not answer with UDP defense status"),
    }
}

/// Fetches a bounded page of active bans via `Req::DefenseBans` (`limit` capped at
/// [`MAX_DEFENSE_BANS_PAGE`]; `0` requests the agent default).
pub async fn fetch_bans(agent_socket: &Path, limit: u32) -> anyhow::Result<wire::DefenseBansReply> {
    let capped_limit = limit.min(MAX_BANS_LIMIT);
    let mut agent = LocalClient::connect(agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let reply = agent
        .request(&wire::LocalRequest::from(Req::DefenseBans(wire::DefenseBans {
            limit: capped_limit,
        })))
        .await
        .context("asking the local agent for active UDP defense bans")?;
    match reply.reply {
        Some(Reply::DefenseBans(mut page)) => {
            if page.bans.len() > MAX_DEFENSE_BANS_PAGE {
                page.bans.truncate(MAX_DEFENSE_BANS_PAGE);
            }
            Ok(page)
        }
        Some(Reply::Notice(notice)) => {
            bail!("defense bans refused: {}", printable(&notice.text))
        }
        _ => bail!("the local agent did not answer with active UDP defense bans"),
    }
}

/// `hopak defense status [--json]`.
pub async fn status(
    agent_socket: &Path,
    args: DefenseStatusArgs,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let doc = fetch_status(agent_socket).await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
    } else {
        render_status(&doc, out)?;
    }
    Ok(())
}

/// `hopak defense bans [--json] [--limit N]`.
pub async fn bans(agent_socket: &Path, args: DefenseBansArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let limit = args.limit.map(|n| n.min(MAX_BANS_LIMIT)).unwrap_or(0);
    let page = fetch_bans(agent_socket, limit).await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&bans_json(&page))?)?;
    } else {
        render_bans(&page, out)?;
    }
    Ok(())
}

/// `hopak defense ban <ip-or-cidr> [--ttl <dur>] [--reason <text>]`.
pub async fn ban(agent_socket: &Path, args: &DefenseBanArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut agent = LocalClient::connect(agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let canonical = args.target.normalized().to_string();
    let ttl_s = args.ttl.map(crate::args::BanTtl::secs).unwrap_or(0);
    let reply = agent
        .request(&wire::LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: canonical,
            ttl_s,
        })))
        .await
        .context("installing a manual UDP defense ban")?;
    match reply.reply {
        Some(Reply::DefenseBan(done)) => {
            let reason = args
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map_or_else(String::new, |text| format!(" (reason: {})", printable(text)));
            writeln!(
                out,
                "banned {} for {}{reason}",
                printable(&done.target),
                format_ttl(done.ttl_s)
            )?;
            Ok(())
        }
        Some(Reply::Notice(notice)) => {
            bail!("ban refused: {}", printable(&notice.text))
        }
        _ => bail!("the local agent did not answer the defense ban request"),
    }
}

/// `hopak defense unban <ip-or-cidr>`.
pub async fn unban(agent_socket: &Path, args: &DefenseUnbanArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut agent = LocalClient::connect(agent_socket)
        .await
        .context("the local agent is not reachable")?;
    let canonical = args.target.normalized().to_string();
    let reply = agent
        .request(&wire::LocalRequest::from(Req::DefenseUnban(wire::DefenseUnban {
            target: canonical,
        })))
        .await
        .context("removing a UDP defense ban")?;
    match reply.reply {
        Some(Reply::DefenseUnban(done)) => {
            if done.removed {
                writeln!(out, "unbanned {}", printable(&done.target))?;
            } else {
                writeln!(out, "no active ban for {}", printable(&done.target))?;
            }
            Ok(())
        }
        Some(Reply::Notice(notice)) => {
            bail!("unban refused: {}", printable(&notice.text))
        }
        _ => bail!("the local agent did not answer the defense unban request"),
    }
}

/// Renders the `hopak defense status` JSON document as human-readable text.
pub fn render_status(doc: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(view) = DefenseView::parse(doc) else {
        writeln!(out, "defense: unavailable")?;
        return Ok(());
    };
    writeln!(out, "mode:            {}", view.mode)?;
    if let Some(notrack) = &view.notrack {
        writeln!(out, "notrack:         {notrack}")?;
    }
    if let Some(nflog) = view.nflog_active {
        let label = if nflog {
            "active (group 88)"
        } else {
            "inactive (degraded)"
        };
        writeln!(out, "nflog:           {label}")?;
    }
    if !view.active_ports.is_empty() {
        let ports: Vec<String> = view.active_ports.iter().map(u16::to_string).collect();
        writeln!(out, "active ports:    {}", ports.join(", "))?;
    }
    match view.flood_ports_label() {
        Some(ports) => writeln!(out, "flood mode:      ACTIVE on port(s) {ports}")?,
        None => writeln!(out, "flood mode:      none")?,
    }
    if let Some((v4, v6, v6_net)) = view.bans_by_scope {
        writeln!(
            out,
            "active bans:     {} (v4 {}, v6 {}, v6/64 {})",
            view.active_bans, v4, v6, v6_net
        )?;
    } else {
        writeln!(out, "active bans:     {}", view.active_bans)?;
    }
    if let Some(tracked) = view.tracked_sources {
        writeln!(out, "tracked sources: {tracked}")?;
    }
    if let Some(known) = view.known_peer_endpoints {
        writeln!(out, "known peers:     {known} endpoint(s)")?;
    }
    writeln!(out, "total drops:     {}", view.total_drops)?;
    if let Some(issued) = view.bans_issued {
        writeln!(out, "bans issued:     {issued}")?;
    }
    if let Some(evicted) = view.bans_evicted {
        writeln!(out, "bans evicted:    {evicted}")?;
    }
    if let Some(dropped) = view.telemetry_dropped {
        writeln!(out, "telemetry drops: {dropped}")?;
    }
    Ok(())
}

/// Renders a bounded [`wire::DefenseBansReply`] page as an aligned text table with every untrusted
/// string escaped via [`printable`].
pub fn render_bans(reply: &wire::DefenseBansReply, out: &mut impl Write) -> anyhow::Result<()> {
    struct Row {
        target: String,
        scope: String,
        origin: String,
        kind: &'static str,
        strikes: String,
        remaining: String,
        dropped: String,
    }

    let entries = reply
        .bans
        .get(..reply.bans.len().min(MAX_DEFENSE_BANS_PAGE))
        .unwrap_or(&reply.bans);
    if entries.is_empty() {
        writeln!(out, "no active bans")?;
        return Ok(());
    }

    let rows: Vec<Row> = entries
        .iter()
        .map(|entry| {
            let origin = printable(&entry.origin).into_owned();
            let kind = ban_mode_label(&entry.origin);
            Row {
                target: printable(&entry.key).into_owned(),
                scope: if entry.scope.is_empty() {
                    "-".to_owned()
                } else {
                    printable(&entry.scope).into_owned()
                },
                origin: if origin.is_empty() { "-".to_owned() } else { origin },
                kind,
                strikes: entry.strikes.to_string(),
                remaining: format_ttl(entry.remaining_s),
                dropped: entry.hits.to_string(),
            }
        })
        .collect();

    let w_target = rows
        .iter()
        .map(|r| r.target.chars().count())
        .max()
        .unwrap_or(0)
        .max("TARGET".len());
    let w_scope = rows
        .iter()
        .map(|r| r.scope.chars().count())
        .max()
        .unwrap_or(0)
        .max("SCOPE".len());
    let w_origin = rows
        .iter()
        .map(|r| r.origin.chars().count())
        .max()
        .unwrap_or(0)
        .max("ORIGIN".len());
    let w_kind = rows
        .iter()
        .map(|r| r.kind.len())
        .max()
        .unwrap_or(0)
        .max("MODE".len());
    let w_strikes = rows
        .iter()
        .map(|r| r.strikes.len())
        .max()
        .unwrap_or(0)
        .max("STRIKES".len());
    let w_remaining = rows
        .iter()
        .map(|r| r.remaining.len())
        .max()
        .unwrap_or(0)
        .max("REMAINING".len());
    let w_dropped = rows
        .iter()
        .map(|r| r.dropped.len())
        .max()
        .unwrap_or(0)
        .max("DROPPED".len());

    writeln!(
        out,
        "{:<w_target$}  {:<w_scope$}  {:<w_origin$}  {:<w_kind$}  {:>w_strikes$}  {:>w_remaining$}  \
         {:>w_dropped$}",
        "TARGET", "SCOPE", "ORIGIN", "MODE", "STRIKES", "REMAINING", "DROPPED"
    )?;
    for row in &rows {
        writeln!(
            out,
            "{:<w_target$}  {:<w_scope$}  {:<w_origin$}  {:<w_kind$}  {:>w_strikes$}  {:>w_remaining$}  \
             {:>w_dropped$}",
            row.target, row.scope, row.origin, row.kind, row.strikes, row.remaining, row.dropped
        )?;
    }
    if usize::try_from(reply.total).is_ok_and(|total| total > rows.len()) {
        writeln!(out, "showing {} of {} active ban(s)", rows.len(), reply.total)?;
    }
    Ok(())
}

/// Converts a [`wire::DefenseBansReply`] page to JSON for `hopak defense bans --json`.
pub fn bans_json(reply: &wire::DefenseBansReply) -> Value {
    let entries = reply
        .bans
        .get(..reply.bans.len().min(MAX_DEFENSE_BANS_PAGE))
        .unwrap_or(&reply.bans);
    let bans: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "key": entry.key,
                "scope": entry.scope,
                "origin": entry.origin,
                "mode": ban_mode_label(&entry.origin),
                "strikes": entry.strikes,
                "remaining_s": entry.remaining_s,
                "hits": entry.hits,
            })
        })
        .collect();
    json!({
        "total": reply.total,
        "bans": bans,
    })
}

/// Classifies a ban entry origin as `"manual"` or `"auto"`.
pub(crate) fn ban_mode_label(origin: &str) -> &'static str {
    if origin == "manual" { "manual" } else { "auto" }
}

/// Formats a ban lifetime in seconds concisely (`45s`, `10m`, `4m 30s`, `2h`, `1h 15m`).
pub fn format_ttl(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    if secs < 3600 {
        let mins = secs / 60;
        let rem = secs % 60;
        return if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        };
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    if mins == 0 {
        format!("{hours}h")
    } else {
        format!("{hours}h {mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_ttl_covers_seconds_minutes_and_hours() {
        assert_eq!(format_ttl(0), "0s");
        assert_eq!(format_ttl(45), "45s");
        assert_eq!(format_ttl(60), "1m");
        assert_eq!(format_ttl(270), "4m 30s");
        assert_eq!(format_ttl(3600), "1h");
        assert_eq!(format_ttl(5400), "1h 30m");
        assert_eq!(format_ttl(86_400), "24h");
    }

    #[test]
    fn render_status_handles_both_agent_and_design_doc_schemas() {
        let agent_schema = json!({
            "mode": "enforce",
            "notrack": "auto",
            "active_bans": 3,
            "flood_ports": [51821, 51822],
            "tracked_sources": 42,
            "total_drops": 9876,
            "bans_issued": 12,
            "bans_evicted": 1,
            "telemetry_dropped": 4,
        });
        let mut buf = Vec::new();
        render_status(&agent_schema, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("mode:            enforce"), "{text}");
        assert!(text.contains("notrack:         auto"), "{text}");
        assert!(
            text.contains("flood mode:      ACTIVE on port(s) 51821, 51822"),
            "{text}"
        );
        assert!(text.contains("active bans:     3"), "{text}");
        assert!(text.contains("tracked sources: 42"), "{text}");
        assert!(text.contains("total drops:     9876"), "{text}");
        assert!(text.contains("bans issued:     12"), "{text}");
        assert!(text.contains("bans evicted:    1"), "{text}");
        assert!(text.contains("telemetry drops: 4"), "{text}");

        let design_schema = json!({
            "mode": "monitor",
            "notrack_effective": [51820, 51821],
            "nflog_active": false,
            "flood_ports": [],
            "active_bans_v4": 2,
            "active_bans_v6": 1,
            "active_bans_v6_net": 3,
            "known_peer_endpoints": 7,
            "dropped_total": 55,
        });
        let mut buf = Vec::new();
        render_status(&design_schema, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("mode:            monitor"), "{text}");
        assert!(text.contains("notrack:         51820, 51821"), "{text}");
        assert!(text.contains("nflog:           inactive (degraded)"), "{text}");
        assert!(text.contains("flood mode:      none"), "{text}");
        assert!(
            text.contains("active bans:     6 (v4 2, v6 1, v6/64 3)"),
            "{text}"
        );
        assert!(text.contains("known peers:     7 endpoint(s)"), "{text}");
        assert!(text.contains("total drops:     55"), "{text}");
    }

    #[test]
    fn render_bans_escapes_untrusted_strings_and_formats_table() {
        let reply = wire::DefenseBansReply {
            bans: vec![
                wire::DefenseBanEntry {
                    key: "198.51.100.42".to_owned(),
                    origin: "quinn_crypto".to_owned(),
                    remaining_s: 270,
                    strikes: 2,
                    hits: 1450,
                    scope: "v4".to_owned(),
                },
                wire::DefenseBanEntry {
                    key: "2001:db8:cafe::/64\x1b[31m\nfake".to_owned(),
                    origin: "manual".to_owned(),
                    remaining_s: 3600,
                    strikes: 1,
                    hits: 0,
                    scope: "v6_net".to_owned(),
                },
            ],
            total: 5,
        };
        let mut buf = Vec::new();
        render_bans(&reply, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("TARGET") && text.contains("REMAINING"), "{text}");
        assert!(
            text.contains("198.51.100.42") && text.contains("quinn_crypto"),
            "{text}"
        );
        assert!(
            text.contains("auto") && text.contains("4m 30s") && text.contains("1450"),
            "{text}"
        );
        assert!(text.contains("manual") && text.contains("1h"), "{text}");
        assert!(!text.contains('\x1b'), "escape sequence leaked:\n{text}");
        assert!(text.contains("\\u{1b}[31m\\nfake"), "{text}");
        assert!(text.contains("showing 2 of 5 active ban(s)"), "{text}");

        let empty = wire::DefenseBansReply {
            bans: vec![],
            total: 0,
        };
        let mut buf = Vec::new();
        render_bans(&empty, &mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "no active bans\n");
    }
}
