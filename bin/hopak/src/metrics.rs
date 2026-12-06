//! `hopak metrics`: the agent's timings and counts, and a few numbers of its status, in Prometheus' text
//! format (version 0.0.4), for a node exporter's textfile collector or a look by hand (DESIGN.md section
//! 15.5, decision-log row 137).
//!
//! Everything comes from the status document the agent sends on its root-only socket; nothing listens and
//! nothing is sent anywhere. Labels are closed sets, the agent's step names and the two interfaces, and a
//! name that is not a plain lower-case identifier is skipped, since the document comes from another
//! process: no member's or device's name, address or key becomes a label.

use std::fmt::Write as _;
use std::io::Write;

use anyhow::bail;
use serde_json::Value;

use crate::defense::DefenseView;

/// The prefix of every metric.
const PREFIX: &str = "hopak";

/// Closed allowlist of `hopak_defense_drops_total{stage=...}` label values
/// (`designs/udp-port-defense-firewall.md` section 3.3).
const DEFENSE_DROP_STAGES: [&str; 9] = [
    "ban_v4",
    "ban_v6",
    "ban_v6_net",
    "autoban_v4",
    "autoban_v6",
    "autoban_v6_net",
    "soft_cap",
    "flood_cap",
    "fast_drop",
];

/// Closed allowlist of `hopak_defense_rejects_total{reason=...}` label values
/// (`designs/udp-port-defense-firewall.md` section 3.3).
const DEFENSE_REJECT_REASONS: [&str; 7] = [
    "size",
    "bad_tag",
    "replay",
    "malformed_initial",
    "unknown_peer",
    "kernel_autoban",
    "kernel_global_cap",
];

/// Closed allowlist of `hopak_defense_flood_mode{port_role=...}` label values
/// (`designs/udp-port-defense-firewall.md` section 3.3).
const DEFENSE_FLOOD_PORT_ROLES: [&str; 4] = ["mesh_wg", "gw_wg", "mesh_quic", "gw_quic"];

/// Whether `name` may stand in a metric name or a label value as it is.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-')
}

/// Seconds from microseconds, as Prometheus wants them.
fn seconds(us: u64) -> String {
    let whole = us / 1_000_000;
    let fraction = us % 1_000_000;
    if fraction == 0 {
        whole.to_string()
    } else {
        let text = format!("{whole}.{fraction:06}");
        text.trim_end_matches('0').to_owned()
    }
}

/// Prints the metrics of `status` in Prometheus' text format.
///
/// # Errors
///
/// The agent sent no `metrics` object (it predates them), or writing failed.
pub fn prometheus(status: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let Some(metrics) = status.get("metrics").filter(|metrics| metrics.is_object()) else {
        bail!(
            "the agent sends no metrics: its hopakd predates them. Install the new hopakd and restart it: \
             sudo systemctl restart hopakd"
        );
    };
    let mut text = String::new();
    steps(metrics, &mut text);
    counts(metrics, &mut text);
    gauges(status, metrics, &mut text);
    edge_metrics(status, &mut text);
    out.write_all(text.as_bytes())?;
    Ok(())
}

fn steps(metrics: &Value, text: &mut String) {
    let bounds: Vec<u64> = metrics["bounds_us"]
        .as_array()
        .map(|bounds| bounds.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let name = format!("{PREFIX}_agent_step_seconds");
    // Writing to a `String` does not fail.
    let _infallible = writeln!(
        text,
        "# HELP {name} How long the agent's steps took since it started, by step."
    );
    let _infallible = writeln!(text, "# TYPE {name} histogram");
    let Some(timings) = metrics["timings"].as_object() else {
        return;
    };
    for (step, timing) in timings.iter().filter(|(step, _)| plain(step)) {
        let buckets: Vec<u64> = timing["buckets"]
            .as_array()
            .map(|buckets| buckets.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let mut cumulative = 0_u64;
        for (bound, bucket) in bounds.iter().zip(&buckets) {
            cumulative = cumulative.saturating_add(*bucket);
            let _infallible = writeln!(
                text,
                "{name}_bucket{{step=\"{step}\",le=\"{}\"}} {cumulative}",
                seconds(*bound)
            );
        }
        let count = timing["count"].as_u64().unwrap_or(0);
        let _infallible = writeln!(text, "{name}_bucket{{step=\"{step}\",le=\"+Inf\"}} {count}");
        let sum = seconds(timing["sum_us"].as_u64().unwrap_or(0));
        let _infallible = writeln!(text, "{name}_sum{{step=\"{step}\"}} {sum}");
        let _infallible = writeln!(text, "{name}_count{{step=\"{step}\"}} {count}");
    }
    let max = format!("{PREFIX}_agent_step_max_seconds");
    let _infallible = writeln!(
        text,
        "# HELP {max} The longest each step took since the agent started."
    );
    let _infallible = writeln!(text, "# TYPE {max} gauge");
    for (step, timing) in timings.iter().filter(|(step, _)| plain(step)) {
        let longest = seconds(timing["max_us"].as_u64().unwrap_or(0));
        let _infallible = writeln!(text, "{max}{{step=\"{step}\"}} {longest}");
    }
}

fn counts(metrics: &Value, text: &mut String) {
    let name = format!("{PREFIX}_agent_events_total");
    let _infallible = writeln!(
        text,
        "# HELP {name} What the agent counted since it started, by event."
    );
    let _infallible = writeln!(text, "# TYPE {name} counter");
    for (event, value) in metrics["counts"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(event, _)| plain(event))
    {
        let _infallible = writeln!(
            text,
            "{name}{{event=\"{event}\"}} {}",
            value.as_u64().unwrap_or(0)
        );
    }
}

fn gauges(status: &Value, metrics: &Value, text: &mut String) {
    let mut gauge = |name: &str, help: &str, value: Option<u64>| {
        if let Some(value) = value {
            let _infallible = writeln!(text, "# HELP {PREFIX}_{name} {help}");
            let _infallible = writeln!(text, "# TYPE {PREFIX}_{name} gauge");
            let _infallible = writeln!(text, "{PREFIX}_{name} {value}");
        }
    };
    gauge(
        "agent_uptime_seconds",
        "Seconds since the agent started.",
        metrics["uptime_s"].as_u64(),
    );
    gauge(
        "roster_version",
        "The version (serial) of the roster in force.",
        status.pointer("/roster/serial").and_then(Value::as_u64),
    );
    gauge(
        "coordinator_connected",
        "1 while the agent's stream to the coordinator is open.",
        status
            .pointer("/coordinator/connected")
            .and_then(Value::as_bool)
            .map(u64::from),
    );
    let spokes = status["spokes"].as_array();
    gauge(
        "devices",
        "Devices (phones, tablets, laptops on the WireGuard app) in the roster.",
        spokes.map(|spokes| u64::try_from(spokes.len()).unwrap_or(u64::MAX)),
    );
    gauge(
        "devices_expiring_soon",
        "Devices that expire soon and need renewing.",
        spokes.map(|spokes| {
            let soon = spokes
                .iter()
                .filter(|spoke| spoke["expiry_soon"] == Value::Bool(true))
                .count();
            u64::try_from(soon).unwrap_or(u64::MAX)
        }),
    );
    gauge(
        "signed_refused",
        "Signed objects the agent refused since it started.",
        status["refused"].as_u64(),
    );
    interfaces(status, text);
    defense_metrics(status, text);
}

/// Adaptive UDP port defense metrics (`designs/udp-port-defense-firewall.md` section 3.3).
/// Omitted when `status["defense"]` is absent. Strictly preserves closed labels: no source IP,
/// peer name, or untrusted string ever enters a metric name or label.
fn defense_metrics(status: &Value, text: &mut String) {
    let raw = &status["defense"];
    let Some(view) = DefenseView::parse(raw) else {
        return;
    };
    if let Some((v4, v6, v6_net)) = view.bans_by_scope {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_defense_active_bans Active UDP port defense bans by scope."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_active_bans gauge");
        let _infallible = writeln!(text, "{PREFIX}_defense_active_bans{{scope=\"v4\"}} {v4}");
        let _infallible = writeln!(text, "{PREFIX}_defense_active_bans{{scope=\"v6\"}} {v6}");
        let _infallible = writeln!(text, "{PREFIX}_defense_active_bans{{scope=\"v6_net\"}} {v6_net}");
    } else {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_defense_active_bans Active UDP port defense bans."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_active_bans gauge");
        let _infallible = writeln!(text, "{PREFIX}_defense_active_bans {}", view.active_bans);
    }

    defense_drops_metrics(raw, view.total_drops, text);
    defense_rejects_metrics(raw, text);
    defense_flood_role_metrics(raw, text);

    let flood_ports = u64::try_from(view.flood_ports.len()).unwrap_or(u64::MAX);
    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_defense_flood_mode_ports Outer UDP tunnel ports currently in Flood Mode."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_flood_mode_ports gauge");
    let _infallible = writeln!(text, "{PREFIX}_defense_flood_mode_ports {flood_ports}");

    let mut optional = |name: &str, kind: &str, help: &str, value: Option<u64>| {
        if let Some(value) = value {
            let _infallible = writeln!(text, "# HELP {PREFIX}_{name} {help}");
            let _infallible = writeln!(text, "# TYPE {PREFIX}_{name} {kind}");
            let _infallible = writeln!(text, "{PREFIX}_{name} {value}");
        }
    };
    optional(
        "defense_tracked_sources",
        "gauge",
        "Unknown offending sources currently tracked by UDP defense.",
        view.tracked_sources,
    );
    optional(
        "defense_bans_issued_total",
        "counter",
        "Total UDP defense bans issued since the agent started.",
        view.bans_issued,
    );
    optional(
        "defense_bans_evicted_total",
        "counter",
        "Total UDP defense bans evicted due to table capacity limits.",
        view.bans_evicted,
    );
    optional(
        "defense_telemetry_dropped_total",
        "counter",
        "UDP defense telemetry events dropped due to full bounded channels.",
        view.telemetry_dropped,
    );
}

/// Emits `hopak_defense_drops_total{stage=...}` over the closed stage allowlist when
/// `drops_by_stage` is present, falling back to unlabeled `hopak_defense_drops_total`.
fn defense_drops_metrics(raw: &Value, total_drops: u64, text: &mut String) {
    let staged: Vec<(&str, u64)> = raw
        .get("drops_by_stage")
        .and_then(Value::as_object)
        .map(|obj| {
            DEFENSE_DROP_STAGES
                .iter()
                .filter_map(|&stage| obj.get(stage).and_then(Value::as_u64).map(|val| (stage, val)))
                .collect()
        })
        .unwrap_or_default();
    if staged.is_empty() {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_defense_drops_total Packets dropped by adaptive UDP port defense."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_drops_total counter");
        let _infallible = writeln!(text, "{PREFIX}_defense_drops_total {total_drops}");
    } else {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_defense_drops_total Packets dropped by adaptive UDP port defense, by stage."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_drops_total counter");
        for (stage, val) in staged {
            let _infallible = writeln!(text, "{PREFIX}_defense_drops_total{{stage=\"{stage}\"}} {val}");
        }
    }
}

/// Emits closed-cardinality Home Edge Shield Prometheus metrics (`hopak_edge_*`) when `edge` is active
/// (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6.3). Never includes IPs or domain labels.
fn edge_metrics(status: &Value, text: &mut String) {
    let Some(edge) = status.get("edge").and_then(Value::as_object) else {
        return;
    };
    if edge.get("mode").and_then(Value::as_str) == Some("off") {
        return;
    }
    let exit_up = u8::from(edge.get("active_exit").and_then(Value::as_str).is_some());
    let exit_state = edge.get("exit_state").and_then(Value::as_str).unwrap_or("");
    let fail_open = u8::from(exit_state == "fail_open_degraded" || exit_state == "emergency_fail_open");
    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_edge_exit_up 1 while an encrypted Home Edge Shield exit tunnel is active."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_exit_up gauge");
    let _infallible = writeln!(text, "{PREFIX}_edge_exit_up {exit_up}");

    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_edge_fail_open_active 1 while fail-open ISP fallback is active."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_fail_open_active gauge");
    let _infallible = writeln!(text, "{PREFIX}_edge_fail_open_active {fail_open}");

    let failovers = edge.get("failover_count").and_then(Value::as_u64).unwrap_or(0);
    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_edge_failovers_total Cumulative Edge Shield exit failover transitions."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_failovers_total counter");
    let _infallible = writeln!(text, "{PREFIX}_edge_failovers_total {failovers}");

    if let Some(dns) = edge.get("dns").and_then(Value::as_object) {
        let u = |k: &str| dns.get(k).and_then(Value::as_u64).unwrap_or(0);
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_edge_dns_queries_total Edge DNS queries processed by closed verdict label."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_dns_queries_total counter");
        for (verdict, val) in [
            ("all", u("total_queries")),
            ("ad_blocked", u("ads_blocked")),
            ("threat_blocked", u("threats_blocked")),
            ("cname_cloak", u("cname_cloaks_blocked")),
            ("dns_rebind", u("rebinding_blocked")),
        ] {
            let _infallible = writeln!(
                text,
                "{PREFIX}_edge_dns_queries_total{{verdict=\"{verdict}\"}} {val}"
            );
        }
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_edge_dns_filter_domains Loaded Edge DNS filter domain count."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_dns_filter_domains gauge");
        let _infallible = writeln!(text, "{PREFIX}_edge_dns_filter_domains {}", u("loaded_domains"));
    }

    if let Some(threats) = edge.get("threats").and_then(Value::as_object) {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_edge_threats_total Home Edge Shield threat events by closed severity label."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_threats_total counter");
        for sev in ["info", "low", "medium", "high", "critical"] {
            let count = threats.get(sev).and_then(Value::as_u64).unwrap_or(0);
            let _infallible = writeln!(text, "{PREFIX}_edge_threats_total{{severity=\"{sev}\"}} {count}");
        }
    }

    if let Some(kernel) = edge.get("kernel").and_then(Value::as_object) {
        let _infallible = writeln!(
            text,
            "# HELP {PREFIX}_edge_drops_total Home Edge Shield kernel packet drops by closed stage."
        );
        let _infallible = writeln!(text, "# TYPE {PREFIX}_edge_drops_total counter");
        for (stage, field) in [
            ("wan_bogon", "wan_bogon_drop"),
            ("lan_spoof", "lan_spoof_drop"),
            ("wan_in", "wan_in_drop"),
            ("lan_in", "lan_in_drop"),
            ("invalid", "invalid_drop"),
            ("quarantine", "quarantine_drop"),
            ("wan_fwd", "wan_fwd_drop"),
            ("tunnel_in", "tunnel_in_drop"),
            ("threat_ip", "threat_ip_drop"),
            ("egress", "egress_drop"),
            ("killswitch", "killswitch_drop"),
        ] {
            let count = kernel.get(field).and_then(Value::as_u64).unwrap_or(0);
            let _infallible = writeln!(text, "{PREFIX}_edge_drops_total{{stage=\"{stage}\"}} {count}");
        }
    }
}

/// Emits `hopak_defense_rejects_total{reason=...}` over the closed rejection-reason allowlist.
fn defense_rejects_metrics(raw: &Value, text: &mut String) {
    let reasons: Vec<(&str, u64)> = raw
        .get("rejects_by_reason")
        .and_then(Value::as_object)
        .map(|obj| {
            DEFENSE_REJECT_REASONS
                .iter()
                .filter_map(|&reason| obj.get(reason).and_then(Value::as_u64).map(|val| (reason, val)))
                .collect()
        })
        .unwrap_or_default();
    if reasons.is_empty() {
        return;
    }
    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_defense_rejects_total Outer UDP packets rejected by adaptive UDP port defense, by \
         reason."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_rejects_total counter");
    for (reason, val) in reasons {
        let _infallible = writeln!(
            text,
            "{PREFIX}_defense_rejects_total{{reason=\"{reason}\"}} {val}"
        );
    }
}

/// Emits `hopak_defense_flood_mode{port_role=...}` (`0` or `1`) over the closed port-role allowlist.
fn defense_flood_role_metrics(raw: &Value, text: &mut String) {
    let roles: Vec<(&str, u64)> = raw
        .get("flood_port_roles")
        .and_then(Value::as_object)
        .map(|obj| {
            DEFENSE_FLOOD_PORT_ROLES
                .iter()
                .filter_map(|&role| {
                    let active = match obj.get(role) {
                        Some(Value::Bool(flag)) => Some(u64::from(*flag)),
                        Some(Value::Number(num)) => num.as_u64().map(|v| u64::from(v > 0)),
                        _ => None,
                    }?;
                    Some((role, active))
                })
                .collect()
        })
        .unwrap_or_default();
    if roles.is_empty() {
        return;
    }
    let _infallible = writeln!(
        text,
        "# HELP {PREFIX}_defense_flood_mode Whether Flood Mode is active on each tunnel port role (0 or 1)."
    );
    let _infallible = writeln!(text, "# TYPE {PREFIX}_defense_flood_mode gauge");
    for (role, active) in roles {
        let _infallible = writeln!(
            text,
            "{PREFIX}_defense_flood_mode{{port_role=\"{role}\"}} {active}"
        );
    }
}

/// Per interface: its peers, and the bytes they moved as the kernel counts them.
fn interfaces(status: &Value, text: &mut String) {
    let rows: Vec<(&str, u64, u64, u64)> = status["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|device| {
            let interface = device["device"].as_str().filter(|name| plain(name))?;
            let peers = device["peers"].as_array()?;
            let sum = |key: &str| {
                peers
                    .iter()
                    .filter_map(|peer| peer[key].as_u64())
                    .fold(0_u64, u64::saturating_add)
            };
            let count = u64::try_from(peers.len()).unwrap_or(u64::MAX);
            Some((interface, count, sum("rx_bytes"), sum("tx_bytes")))
        })
        .collect();
    for (name, kind, help, pick) in [
        (
            "interface_peers",
            "gauge",
            "WireGuard peers on the interface.",
            1_usize,
        ),
        (
            "interface_received_bytes_total",
            "counter",
            "Bytes received from the interface's peers.",
            2,
        ),
        (
            "interface_sent_bytes_total",
            "counter",
            "Bytes sent to the interface's peers.",
            3,
        ),
    ] {
        if rows.is_empty() {
            return;
        }
        let _infallible = writeln!(text, "# HELP {PREFIX}_{name} {help}");
        let _infallible = writeln!(text, "# TYPE {PREFIX}_{name} {kind}");
        for (interface, peers, rx, tx) in &rows {
            let value = match pick {
                1 => peers,
                2 => rx,
                _ => tx,
            };
            let _infallible = writeln!(text, "{PREFIX}_{name}{{interface=\"{interface}\"}} {value}");
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn printed(status: &Value) -> String {
        let mut out = Vec::new();
        prometheus(status, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn status() -> Value {
        json!({
            "roster": { "serial": 7 },
            "coordinator": { "connected": true },
            "spokes": [ { "expiry_soon": true }, { "expiry_soon": false } ],
            "refused": 2,
            "devices": [
                { "device": "hpk0", "peers": [ { "rx_bytes": 10, "tx_bytes": 20 }, { "rx_bytes": 5 } ] },
                { "device": "hpk-gw0", "error": "no such device" }
            ],
            "metrics": {
                "uptime_s": 90,
                "bounds_us": [1, 2, 4],
                "timings": {
                    "apply": {
                        "count": 3, "sum_us": 1_500_002, "max_us": 1_500_000, "buckets": [0, 1, 1, 1]
                    },
                    "Evil\"} 1\nx": { "count": 1, "sum_us": 1, "buckets": [1, 0, 0, 0] }
                },
                "counts": { "peer_ops": 4, "bad name": 9 }
            }
        })
    }

    #[test]
    fn a_step_is_a_histogram_with_cumulative_buckets_in_seconds() {
        let text = printed(&status());
        for line in [
            "# TYPE hopak_agent_step_seconds histogram",
            "hopak_agent_step_seconds_bucket{step=\"apply\",le=\"0.000001\"} 0",
            "hopak_agent_step_seconds_bucket{step=\"apply\",le=\"0.000002\"} 1",
            "hopak_agent_step_seconds_bucket{step=\"apply\",le=\"0.000004\"} 2",
            "hopak_agent_step_seconds_bucket{step=\"apply\",le=\"+Inf\"} 3",
            "hopak_agent_step_seconds_sum{step=\"apply\"} 1.500002",
            "hopak_agent_step_seconds_count{step=\"apply\"} 3",
            "hopak_agent_step_max_seconds{step=\"apply\"} 1.5",
            "hopak_agent_events_total{event=\"peer_ops\"} 4",
            "hopak_agent_uptime_seconds 90",
            "hopak_roster_version 7",
            "hopak_coordinator_connected 1",
            "hopak_devices 2",
            "hopak_devices_expiring_soon 1",
            "hopak_signed_refused 2",
            "hopak_interface_peers{interface=\"hpk0\"} 2",
            "hopak_interface_received_bytes_total{interface=\"hpk0\"} 15",
            "hopak_interface_sent_bytes_total{interface=\"hpk0\"} 20",
        ] {
            assert!(text.lines().any(|printed| printed == line), "{line:?} in\n{text}");
        }
        assert!(
            !text.contains("hpk-gw0"),
            "an interface the agent could not read has no line"
        );
    }

    #[test]
    fn names_from_the_document_that_are_not_plain_are_left_out() {
        let text = printed(&status());
        assert!(!text.contains("Evil") && !text.contains("bad name"), "{text}");
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert_eq!(line.split(' ').count(), 2, "one name and one value: {line:?}");
        }
    }

    #[test]
    fn an_agent_without_metrics_is_named_as_too_old() {
        let error = prometheus(&json!({ "roster": { "serial": 1 } }), &mut Vec::new()).unwrap_err();
        assert!(error.to_string().contains("predates them"), "{error}");
    }

    #[test]
    fn seconds_are_exact_decimals() {
        assert_eq!(seconds(0), "0");
        assert_eq!(seconds(1), "0.000001");
        assert_eq!(seconds(1_048_576), "1.048576");
        assert_eq!(seconds(2_000_000), "2");
        assert_eq!(seconds(u64::MAX), "18446744073709.551615");
    }

    #[test]
    fn defense_metrics_use_closed_labels_and_are_omitted_when_absent() {
        let without = printed(&status());
        assert!(!without.contains("hopak_defense_"), "{without}");

        let mut scoped = status();
        scoped["defense"] = json!({
            "mode": "enforce",
            "notrack": "auto",
            "flood_ports": [51_821, 51_822],
            "active_bans_v4": 3,
            "active_bans_v6": 1,
            "active_bans_v6_net": 2,
            "tracked_sources": 14,
            "total_drops": 4200,
            "bans_issued": 9,
            "bans_evicted": 1,
            "telemetry_dropped": 2,
            "attacker_ip": "198.51.100.42",
        });
        let text = printed(&scoped);
        for line in [
            "hopak_defense_active_bans{scope=\"v4\"} 3",
            "hopak_defense_active_bans{scope=\"v6\"} 1",
            "hopak_defense_active_bans{scope=\"v6_net\"} 2",
            "hopak_defense_drops_total 4200",
            "hopak_defense_flood_mode_ports 2",
            "hopak_defense_tracked_sources 14",
            "hopak_defense_bans_issued_total 9",
            "hopak_defense_bans_evicted_total 1",
            "hopak_defense_telemetry_dropped_total 2",
        ] {
            assert!(text.lines().any(|printed| printed == line), "{line:?} in\n{text}");
        }
        assert!(
            !text.contains("198.51.100.42"),
            "raw IP leaked into metrics:\n{text}"
        );
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert_eq!(line.split(' ').count(), 2, "one name and one value: {line:?}");
        }

        let mut aggregate = status();
        aggregate["defense"] = json!({
            "mode": "monitor",
            "active_bans": 5,
            "flood_ports": [],
            "total_drops": 77,
        });
        let text = printed(&aggregate);
        assert!(
            text.lines().any(|line| line == "hopak_defense_active_bans 5"),
            "{text}"
        );
        assert!(
            text.lines().any(|line| line == "hopak_defense_drops_total 77"),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line == "hopak_defense_flood_mode_ports 0"),
            "{text}"
        );
    }

    #[test]
    fn defense_metrics_emit_closed_label_stage_reason_and_port_role_subobjects() {
        // Closed-label sub-objects from `hopakd`: allowlisted labels emit cleanly; unknown/hostile
        // keys are silently dropped and flood role counts clamp strictly to 0 or 1.
        let mut detailed = status();
        detailed["defense"] = json!({
            "mode": "enforce",
            "active_bans_v4": 1,
            "active_bans_v6": 0,
            "active_bans_v6_net": 2,
            "flood_ports": [51_821],
            "total_drops": 500,
            "drops_by_stage": {
                "ban_v4": 100,
                "ban_v6": 20,
                "ban_v6_net": 30,
                "autoban_v4": 40,
                "autoban_v6": 5,
                "autoban_v6_net": 6,
                "soft_cap": 7,
                "flood_cap": 8,
                "fast_drop": 284,
                "198.51.100.42": 999,
                "evil\"} 1\nx": 777,
            },
            "rejects_by_reason": {
                "size": 11,
                "bad_tag": 22,
                "replay": 33,
                "malformed_initial": 44,
                "unknown_peer": 55,
                "kernel_autoban": 66,
                "kernel_global_cap": 77,
                "2001:db8::1": 888,
            },
            "flood_port_roles": {
                "mesh_wg": 1,
                "gw_wg": 0,
                "mesh_quic": 5,
                "gw_quic": false,
                "198.51.100.99": 1,
            },
        });
        let text = printed(&detailed);
        for line in [
            "hopak_defense_drops_total{stage=\"ban_v4\"} 100",
            "hopak_defense_drops_total{stage=\"ban_v6\"} 20",
            "hopak_defense_drops_total{stage=\"ban_v6_net\"} 30",
            "hopak_defense_drops_total{stage=\"autoban_v4\"} 40",
            "hopak_defense_drops_total{stage=\"autoban_v6\"} 5",
            "hopak_defense_drops_total{stage=\"autoban_v6_net\"} 6",
            "hopak_defense_drops_total{stage=\"soft_cap\"} 7",
            "hopak_defense_drops_total{stage=\"flood_cap\"} 8",
            "hopak_defense_drops_total{stage=\"fast_drop\"} 284",
            "hopak_defense_rejects_total{reason=\"size\"} 11",
            "hopak_defense_rejects_total{reason=\"bad_tag\"} 22",
            "hopak_defense_rejects_total{reason=\"replay\"} 33",
            "hopak_defense_rejects_total{reason=\"malformed_initial\"} 44",
            "hopak_defense_rejects_total{reason=\"unknown_peer\"} 55",
            "hopak_defense_rejects_total{reason=\"kernel_autoban\"} 66",
            "hopak_defense_rejects_total{reason=\"kernel_global_cap\"} 77",
            "hopak_defense_flood_mode{port_role=\"mesh_wg\"} 1",
            "hopak_defense_flood_mode{port_role=\"gw_wg\"} 0",
            "hopak_defense_flood_mode{port_role=\"mesh_quic\"} 1",
            "hopak_defense_flood_mode{port_role=\"gw_quic\"} 0",
            "hopak_defense_flood_mode_ports 1",
        ] {
            assert!(text.lines().any(|printed| printed == line), "{line:?} in\n{text}");
        }
        assert!(
            !text.lines().any(|line| line == "hopak_defense_drops_total 500"),
            "staged drops should replace unlabeled fallback:\n{text}"
        );
        for forbidden in ["198.51.100.42", "198.51.100.99", "2001:db8::1", "evil"] {
            assert!(
                !text.contains(forbidden),
                "untrusted label {forbidden} leaked:\n{text}"
            );
        }
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert_eq!(line.split(' ').count(), 2, "one name and one value: {line:?}");
        }
    }
}
