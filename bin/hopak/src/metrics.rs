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

/// The prefix of every metric.
const PREFIX: &str = "hopak";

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
}
