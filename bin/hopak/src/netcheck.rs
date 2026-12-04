//! `hopak netcheck` (DESIGN.md section 15.5): probes local interfaces, IPv4/IPv6 reachability, interface
//! MTUs, and UDP NAT/endpoint diagnostics cleanly without requiring root privileges.
//!
//! Every network probe runs under an explicit timeout (`--timeout`, default 2 s) so the command never hangs
//! in offline or firewalled environments.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use hopak_host::{LinuxHost, Nft, Proc};
use hopakd::random;
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use crate::args::{NetcheckArgs, Paths};
use crate::status;
use crate::untrusted::printable;

/// Documentation-range IPv4 destination used purely for a zero-packet kernel route lookup (`connect()`).
const ROUTE_PROBE_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 51_820);
/// Documentation-range IPv6 destination used purely for a zero-packet kernel route lookup (`connect()`).
const ROUTE_PROBE_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1)),
    51_820,
);
/// Diagnostic UDP probe prefix.
const PROBE_MAGIC: &[u8] = b"hopak-netcheck-v1 ";
/// Maximum diagnostic UDP reply size accepted.
const MAX_REPLY_BYTES: usize = 512;

/// IPv4 or IPv6 local UDP stack and default-route probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyCheck {
    /// Whether an ephemeral UDP socket could be bound for this family.
    pub udp_bind: bool,
    /// Whether the kernel has a route to a non-local unicast address in this family.
    pub default_route: bool,
    /// Preferred local source address selected by the kernel routing table, if any.
    pub preferred_local: Option<IpAddr>,
    /// Error detail when binding or routing failed.
    pub error: Option<String>,
}

/// Result of one explicit UDP endpoint probe (`--probe host:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointProbe {
    /// Original target string.
    pub target: String,
    /// Resolved socket address, if resolution succeeded.
    pub resolved: Option<SocketAddr>,
    /// Local UDP socket address bound for the probe.
    pub local_addr: Option<SocketAddr>,
    /// Round-trip time in milliseconds when a reply arrived.
    pub rtt_ms: Option<u64>,
    /// Reflexive `ip:port` reported by the responder, if parsed from the reply.
    pub reflexive: Option<SocketAddr>,
    /// Short outcome (`replied`, `timeout`, `resolve-failed`, `send-failed`, `bind-failed`).
    pub status: String,
    /// Detail on failure.
    pub detail: Option<String>,
}

/// NAT mapping consistency inferred from reflexive endpoint observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMapping {
    /// No reflexive endpoint was observed.
    Unknown,
    /// One reflexive endpoint was observed (need 2+ probes to test mapping consistency).
    SingleObserved,
    /// Multiple probes reported the same reflexive `ip:port` (endpoint-independent / cone-like).
    Consistent,
    /// Multiple probes reported different reflexive addresses/ports (endpoint-dependent / symmetric).
    Varying,
}

impl NatMapping {
    /// Classifies NAT mapping consistency from observed reflexive endpoints.
    pub fn classify(observed: &[SocketAddr]) -> Self {
        let Some((first, rest)) = observed.split_first() else {
            return Self::Unknown;
        };
        if rest.is_empty() {
            return Self::SingleObserved;
        }
        if rest.iter().all(|addr| addr == first) {
            Self::Consistent
        } else {
            Self::Varying
        }
    }

    /// Short machine-readable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::SingleObserved => "single-observed",
            Self::Consistent => "consistent",
            Self::Varying => "varying",
        }
    }
}

/// Checks local UDP bind capability and kernel route availability for one address family without sending
/// any packets on the wire.
async fn check_family(bind_addr: SocketAddr, route_target: SocketAddr) -> FamilyCheck {
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(error) => {
            return FamilyCheck {
                udp_bind: false,
                default_route: false,
                preferred_local: None,
                error: Some(error.to_string()),
            };
        }
    };
    match socket.connect(route_target).await {
        Ok(()) => FamilyCheck {
            udp_bind: true,
            default_route: true,
            preferred_local: socket.local_addr().ok().map(|addr| addr.ip()),
            error: None,
        },
        Err(error) => FamilyCheck {
            udp_bind: true,
            default_route: false,
            preferred_local: None,
            error: Some(error.to_string()),
        },
    }
}

/// Reads `/sys/class/net/<iface>/mtu`, returning `None` if the interface is absent or unreadable.
fn read_interface_mtu(iface: &str) -> Option<u32> {
    if iface.is_empty()
        || !iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let path = Path::new("/sys/class/net").join(iface).join("mtu");
    fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

/// Attempts to parse a reflexive `SocketAddr` from a diagnostic UDP reply (either bare `<ip>:<port>` or
/// `observed <ip>:<port>`).
fn parse_reflexive(reply: &[u8]) -> Option<SocketAddr> {
    let text = std::str::from_utf8(reply).ok()?.trim();
    let candidate = text.strip_prefix("observed ").unwrap_or(text).trim();
    candidate.parse::<SocketAddr>().ok()
}

/// Builds a failed [`EndpointProbe`] outcome.
fn failed_probe(
    target: &str,
    resolved: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    status: &str,
    detail: String,
) -> EndpointProbe {
    EndpointProbe {
        target: target.to_owned(),
        resolved,
        local_addr,
        rtt_ms: None,
        reflexive: None,
        status: status.to_owned(),
        detail: Some(detail),
    }
}

/// Resolves a `host:port` probe target under `timeout`, returning `(status, detail)` on failure.
async fn resolve_target(target: &str, timeout: Duration) -> Result<SocketAddr, (&'static str, String)> {
    match tokio::time::timeout(timeout, tokio::net::lookup_host(target)).await {
        Ok(Ok(mut addrs)) => addrs
            .next()
            .ok_or(("resolve-failed", "resolved to no addresses".to_owned())),
        Ok(Err(error)) => Err(("resolve-failed", error.to_string())),
        Err(_) => Err((
            "resolve-timeout",
            format!("DNS lookup timed out after {} s", timeout.as_secs()),
        )),
    }
}

/// Probes one UDP `host:port` target under `timeout`.
async fn probe_udp_endpoint(target: &str, timeout: Duration) -> EndpointProbe {
    let remote = match resolve_target(target, timeout).await {
        Ok(addr) => addr,
        Err((status, detail)) => return failed_probe(target, None, None, status, detail),
    };
    let bind_addr = match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(error) => {
            return failed_probe(target, Some(remote), None, "bind-failed", error.to_string());
        }
    };
    let local_addr = socket.local_addr().ok();

    let mut nonce = [0_u8; 8];
    let _ignore_rand_err = random(&mut nonce, "netcheck probe nonce");
    let mut payload = Vec::with_capacity(PROBE_MAGIC.len() + 16);
    payload.extend_from_slice(PROBE_MAGIC);
    payload.extend_from_slice(hopakd::text::hex(&nonce).as_bytes());

    let started = Instant::now();
    if let Err(error) = socket.send_to(&payload, remote).await {
        return failed_probe(target, Some(remote), local_addr, "send-failed", error.to_string());
    }

    let mut reply_buf = [0_u8; MAX_REPLY_BYTES];
    match tokio::time::timeout(timeout, socket.recv_from(&mut reply_buf)).await {
        Ok(Ok((len, _from))) => {
            let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let reply = reply_buf.get(..len).unwrap_or_default();
            EndpointProbe {
                target: target.to_owned(),
                resolved: Some(remote),
                local_addr,
                rtt_ms: Some(rtt_ms),
                reflexive: parse_reflexive(reply),
                status: "replied".to_owned(),
                detail: None,
            }
        }
        Ok(Err(error)) => failed_probe(target, Some(remote), local_addr, "recv-failed", error.to_string()),
        Err(_) => failed_probe(
            target,
            Some(remote),
            local_addr,
            "timeout",
            format!("no UDP reply within {} s", timeout.as_secs()),
        ),
    }
}

/// Queries local LAN addresses and default-route uplinks via unprivileged netlink.
async fn local_interfaces() -> (Vec<String>, Vec<String>, BTreeMap<String, u32>, Option<String>) {
    let mut mtus = BTreeMap::new();
    for iface in ["hpk0", "hpk-gw0"] {
        if let Some(mtu) = read_interface_mtu(iface) {
            mtus.insert(iface.to_owned(), mtu);
        }
    }
    let (host, connection) = match LinuxHost::connect(Nft::default()) {
        Ok(pair) => pair,
        Err(error) => return (Vec::new(), Vec::new(), mtus, Some(error.to_string())),
    };
    let task = tokio::spawn(connection);
    let lan = host
        .lan_addresses(None)
        .await
        .map(|addrs| addrs.into_iter().map(|ip| ip.to_string()).collect())
        .unwrap_or_default();
    let uplinks: Vec<String> = host
        .default_route_interfaces()
        .await
        .map(|ifaces| ifaces.into_iter().map(|name| name.to_string()).collect())
        .unwrap_or_default();
    for iface in &uplinks {
        if let Some(mtu) = read_interface_mtu(iface) {
            mtus.insert(iface.clone(), mtu);
        }
    }
    drop(host);
    task.abort();
    (lan, uplinks, mtus, None)
}

/// Collects netcheck diagnostics as a JSON document.
pub async fn collect(paths: &Paths, args: &NetcheckArgs) -> Value {
    let timeout = Duration::from_secs(args.timeout);
    let ipv4 = check_family(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        ROUTE_PROBE_V4,
    )
    .await;
    let ipv6 = check_family(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ROUTE_PROBE_V6,
    )
    .await;
    let (lan_addresses, uplinks, mtus, netlink_error) = local_interfaces().await;
    let proc = Proc::default();
    let ipv6_all_disabled = format!("{:?}", proc.flag("net.ipv6.conf.all.disable_ipv6").ok());

    let agent_summary = match status::fetch(&paths.agent_socket).await {
        Ok(doc) => {
            let peers: Vec<Value> = doc
                .get("devices")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .flat_map(|dev| dev.get("peers").and_then(Value::as_array).into_iter().flatten())
                .map(|peer| {
                    json!({
                        "name": peer.get("name").cloned().unwrap_or(Value::Null),
                        "node_id": peer.get("node_id").cloned().unwrap_or(Value::Null),
                        "endpoint": peer.get("endpoint").cloned().unwrap_or(Value::Null),
                        "handshake_age_s": peer.get("handshake_age_s").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            json!({
                "reachable": true,
                "node": doc.pointer("/node/name").cloned().unwrap_or(Value::Null),
                "mesh_port": doc.pointer("/node/mesh_port").cloned().unwrap_or(Value::Null),
                "gw_port": doc.pointer("/node/gw_port").cloned().unwrap_or(Value::Null),
                "peers": peers,
            })
        }
        Err(error) => json!({
            "reachable": false,
            "note": format!("local agent not queried ({error:#}); run as root for mesh peer details"),
        }),
    };

    let mut probes = Vec::with_capacity(args.probes.len());
    for target in &args.probes {
        probes.push(probe_udp_endpoint(target, timeout).await);
    }
    let observed_reflexive: Vec<SocketAddr> = probes.iter().filter_map(|p| p.reflexive).collect();
    let nat_mapping = NatMapping::classify(&observed_reflexive);

    let probe_json: Vec<Value> = probes
        .iter()
        .map(|probe| {
            json!({
                "target": probe.target,
                "resolved": probe.resolved.map(|addr| addr.to_string()),
                "local_addr": probe.local_addr.map(|addr| addr.to_string()),
                "rtt_ms": probe.rtt_ms,
                "reflexive": probe.reflexive.map(|addr| addr.to_string()),
                "status": probe.status,
                "detail": probe.detail,
            })
        })
        .collect();

    json!({
        "ipv4": {
            "udp_bind": ipv4.udp_bind,
            "default_route": ipv4.default_route,
            "preferred_local": ipv4.preferred_local.map(|ip| ip.to_string()),
            "error": ipv4.error,
        },
        "ipv6": {
            "udp_bind": ipv6.udp_bind,
            "default_route": ipv6.default_route,
            "preferred_local": ipv6.preferred_local.map(|ip| ip.to_string()),
            "all_disabled_flag": ipv6_all_disabled,
            "error": ipv6.error,
        },
        "interfaces": {
            "lan_addresses": lan_addresses,
            "default_uplinks": uplinks,
            "mtus": mtus,
            "error": netlink_error,
        },
        "nat": {
            "mapping": nat_mapping.as_str(),
            "reflexive_observed": observed_reflexive.iter().map(ToString::to_string).collect::<Vec<_>>(),
        },
        "probes": probe_json,
        "agent": agent_summary,
    })
}

/// Renders a netcheck report as human-readable text.
pub fn render_text(report: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    writeln!(out, "hopak netcheck:")?;
    for family in ["ipv4", "ipv6"] {
        let info = report.get(family).unwrap_or(&Value::Null);
        let bind = if info.get("udp_bind") == Some(&Value::Bool(true)) {
            "ok"
        } else {
            "failed"
        };
        let route = if info.get("default_route") == Some(&Value::Bool(true)) {
            "yes"
        } else {
            "no"
        };
        let local = info.get("preferred_local").and_then(Value::as_str).unwrap_or("-");
        writeln!(
            out,
            "  {family}: udp_bind={bind}, default_route={route}, local={local}"
        )?;
    }

    let lan: Vec<&str> = report
        .pointer("/interfaces/lan_addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let uplinks: Vec<&str> = report
        .pointer("/interfaces/default_uplinks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    writeln!(
        out,
        "  interfaces: uplinks=[{}], lan=[{}]",
        uplinks.join(", "),
        lan.join(", ")
    )?;
    if let Some(mtus) = report.pointer("/interfaces/mtus").and_then(Value::as_object)
        && !mtus.is_empty()
    {
        let pairs: Vec<String> = mtus
            .iter()
            .map(|(name, mtu)| format!("{}={}", printable(name), mtu))
            .collect();
        writeln!(out, "  mtu: {}", pairs.join(", "))?;
    }

    let mapping = report
        .pointer("/nat/mapping")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let reflexive: Vec<&str> = report
        .pointer("/nat/reflexive_observed")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if reflexive.is_empty() {
        writeln!(
            out,
            "  nat: mapping={mapping} (pass --probe HOST:PORT to test UDP reachability)"
        )?;
    } else {
        writeln!(
            out,
            "  nat: mapping={mapping}, observed=[{}]",
            reflexive.join(", ")
        )?;
    }

    render_probes_and_agent(report, out)
}

/// Renders the UDP probe lines and optional local agent summary of [`render_text`].
fn render_probes_and_agent(report: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    for probe in report
        .get("probes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let target = printable(probe.get("target").and_then(Value::as_str).unwrap_or("-"));
        let status_text = printable(probe.get("status").and_then(Value::as_str).unwrap_or("-"));
        let rtt = probe
            .get("rtt_ms")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
        let obs = probe.get("reflexive").and_then(Value::as_str).unwrap_or("-");
        writeln!(
            out,
            "  probe {target}: status={status_text}, rtt={rtt}, reflexive={obs}"
        )?;
    }

    if report.pointer("/agent/reachable") == Some(&Value::Bool(true)) {
        let peers = report
            .pointer("/agent/peers")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        writeln!(
            out,
            "  agent: reachable (node {}, {peers} configured peer(s))",
            printable(
                report
                    .pointer("/agent/node")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
            )
        )?;
    } else if let Some(note) = report.pointer("/agent/note").and_then(Value::as_str) {
        writeln!(out, "  agent: {}", printable(note))?;
    }
    Ok(())
}

/// `hopak netcheck` (DESIGN.md section 15.5).
pub async fn run(paths: &Paths, args: &NetcheckArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let report = collect(paths, args).await;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_text(&report, out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_mapping_classification_and_reflexive_parser() {
        let a: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let b: SocketAddr = "192.0.2.10:40001".parse().unwrap();
        assert_eq!(NatMapping::classify(&[]), NatMapping::Unknown);
        assert_eq!(NatMapping::classify(&[a]), NatMapping::SingleObserved);
        assert_eq!(NatMapping::classify(&[a, a]), NatMapping::Consistent);
        assert_eq!(NatMapping::classify(&[a, b]), NatMapping::Varying);

        assert_eq!(parse_reflexive(b"192.0.2.10:40000\n"), Some(a));
        assert_eq!(parse_reflexive(b"observed 192.0.2.10:40000"), Some(a));
        assert_eq!(parse_reflexive(b"not an address"), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_probe_measures_rtt_and_parses_reflexive_reply() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            let (_, peer) = responder.recv_from(&mut buf).await.unwrap();
            let reply = format!("observed {peer}\n");
            responder.send_to(reply.as_bytes(), peer).await.unwrap();
        });

        let result = probe_udp_endpoint(&addr.to_string(), Duration::from_secs(2)).await;
        task.await.unwrap();
        assert_eq!(result.status, "replied", "{result:?}");
        assert!(result.rtt_ms.is_some(), "{result:?}");
        assert_eq!(
            result.reflexive.as_ref().map(SocketAddr::ip),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            result.reflexive.as_ref().map(SocketAddr::port),
            result.local_addr.as_ref().map(SocketAddr::port)
        );
    }
}
