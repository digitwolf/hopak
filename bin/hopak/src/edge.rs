//! `hopak edge` (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §10): configure, inspect, and
//! manage Home Edge Shield (perimeter firewall, encrypted exit failover, ad/malware DNS blocking,
//! behavioral threat monitoring, client containment, and isolated third-party WireGuard exits).
//!
//! Every untrusted string returned by `hopakd` passes through [`printable`] before printing. Private keys
//! imported via `hopak edge ext add --conf` are stored atomically at mode `0600` under
//! `/var/lib/hopak/ext-exits/<name>.key` and never printed to stdout or stderr.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use anyhow::{Context, bail};
use hopak_core::IpNet;
use hopak_core::edge::{EdgeMode, FailMode, Ipv6Mode, LanTopology};
use hopak_proto::wire::{self, local_reply::Reply, local_request::Req};
use hopakd::LocalClient;
use hopakd::edge::config::{
    EdgeSettings, ExternalExitProfile, delete_external_wg_secret, import_wireguard_conf,
    save_external_wg_secret,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::args::{
    EdgeBypassCommand, EdgeClientsArgs, EdgeCommand, EdgeDnsCommand, EdgeExitCommand, EdgeExtCommand,
    EdgeFailModeArgs, EdgeFeedsCommand, EdgeQuarantineArgs, EdgeSetupArgs, EdgeStatusArgs, EdgeThreatsArgs,
    EdgeUnquarantineArgs, Paths,
};
use crate::untrusted::printable;

/// Dispatches `hopak edge <subcommand>`.
///
/// # Errors
///
/// Returns an error if arguments are invalid, disk persistence fails, or `agent.sock` refuses the call.
pub async fn run(paths: &Paths, cmd: EdgeCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match cmd {
        EdgeCommand::Setup(args) => run_setup(&args, out),
        EdgeCommand::Status(args) => run_status(&paths.agent_socket, &args, out).await,
        EdgeCommand::Exit(sub) => run_exit(&paths.agent_socket, sub, out).await,
        EdgeCommand::FailMode(args) => run_fail_mode(&paths.agent_socket, &args, out).await,
        EdgeCommand::Threats(args) => run_threats(&paths.agent_socket, &args, out).await,
        EdgeCommand::Clients(args) => run_clients(&paths.agent_socket, &args, out).await,
        EdgeCommand::Dns(sub) => run_dns(&paths.agent_socket, sub, out).await,
        EdgeCommand::Quarantine(args) => run_quarantine(&paths.agent_socket, &args, out).await,
        EdgeCommand::Unquarantine(args) => run_unquarantine(&paths.agent_socket, &args, out).await,
        EdgeCommand::Bypass(sub) => run_bypass(&paths.agent_socket, sub, out).await,
        EdgeCommand::Feeds(sub) => run_feeds(&paths.agent_socket, sub, out).await,
        EdgeCommand::Ext(sub) => run_ext(sub, out),
    }
}

fn run_setup(args: &EdgeSetupArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut settings = EdgeSettings::load(&args.state_dir).unwrap_or_default();
    if let Some(wan) = &args.wan {
        wan.clone_into(&mut settings.wan_if);
    }
    if let Some(lan) = &args.lan {
        lan.clone_into(&mut settings.lan_if);
    }
    if let Some(cidr) = &args.lan_cidr {
        settings.lan_cidr = parse_cidr_arg(cidr)?;
    }
    if let Some(gw) = args.lan_gw {
        settings.lan_gw_ip = gw;
    }
    if let Some(topo) = args.topology {
        settings.lan_topology = match topo {
            crate::args::EdgeTopologyArg::Bridge => LanTopology::Bridge,
            crate::args::EdgeTopologyArg::NatDownstream => LanTopology::NatDownstream,
        };
    }
    if let Some(mode) = args.mode {
        settings.mode = match mode {
            crate::args::EdgeModeArg::Off => EdgeMode::Off,
            crate::args::EdgeModeArg::Monitor => EdgeMode::Monitor,
            crate::args::EdgeModeArg::Enforce => EdgeMode::Enforce,
        };
    }
    if let Some(fm) = args.fail_mode {
        settings.fail_mode = match fm {
            crate::args::EdgeFailModeArg::Open => FailMode::Open,
            crate::args::EdgeFailModeArg::Closed => FailMode::Closed,
        };
    }
    if let Some(v6) = args.ipv6 {
        settings.ipv6_mode = match v6 {
            crate::args::EdgeIpv6Arg::BlockLanLeak => Ipv6Mode::BlockLanLeak,
            crate::args::EdgeIpv6Arg::Tunnel => Ipv6Mode::Tunnel,
        };
    }
    if let Some(enforce) = args.enforce_dns {
        settings.enforce_dns = enforce;
    }
    if let Some(modem) = args.modem_ui {
        settings.modem_ui_ip = Some(modem);
    }
    settings
        .save(&args.state_dir)
        .with_context(|| format!("saving edge.json in {}", args.state_dir.display()))?;
    writeln!(
        out,
        "Edge Shield saved to {}/edge.json (mode={}, topology={}, wan={}, lan={}, lan_cidr={}, fail_mode={}).\n\
         Restart hopakd to apply interface or mode changes.",
        args.state_dir.display(),
        settings.mode,
        settings.lan_topology,
        printable(&settings.wan_if),
        printable(&settings.lan_if),
        settings.lan_cidr,
        settings.fail_mode,
    )?;
    Ok(())
}

async fn run_status(sock: &Path, args: &EdgeStatusArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let val = call_edge_json(sock, Req::EdgeStatus(wire::EdgeStatus {})).await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
        return Ok(());
    }
    render_status_human(&val, out)
}

fn render_status_human(val: &Value, out: &mut impl Write) -> anyhow::Result<()> {
    let s = |key: &str| {
        val.get(key)
            .and_then(Value::as_str)
            .map_or_else(|| "-".to_owned(), |t| printable(t).into_owned())
    };
    writeln!(
        out,
        "Home Edge Shield: mode={}  topology={}  fail_mode={}",
        s("mode"),
        s("lan_topology"),
        s("fail_mode")
    )?;
    writeln!(
        out,
        "  interfaces: wan={}  lan={} ({})  ipv6={}",
        s("wan_if"),
        s("lan_if"),
        s("lan_cidr"),
        s("ipv6_mode")
    )?;
    writeln!(
        out,
        "  exit: state={}  active={}  failovers={}  fail_open={}  fail_closed={}",
        s("exit_state"),
        s("active_exit"),
        val.get("failover_count").and_then(Value::as_u64).unwrap_or(0),
        val.get("fail_open_count").and_then(Value::as_u64).unwrap_or(0),
        val.get("fail_closed_count").and_then(Value::as_u64).unwrap_or(0),
    )?;
    if let Some(dns) = val.get("dns").and_then(Value::as_object) {
        let u = |k: &str| dns.get(k).and_then(Value::as_u64).unwrap_or(0);
        writeln!(
            out,
            "  dns: queries={}  ads_blocked={}  threats_blocked={}  cname_cloaks={}  rebind_blocked={}  domains={}  paused={}s",
            u("total_queries"),
            u("ads_blocked"),
            u("threats_blocked"),
            u("cname_cloaks_blocked"),
            u("rebinding_blocked"),
            u("loaded_domains"),
            u("adblock_paused_s"),
        )?;
    }
    if let Some(k) = val.get("kernel").and_then(Value::as_object) {
        let u = |key: &str| k.get(key).and_then(Value::as_u64).unwrap_or(0);
        writeln!(
            out,
            "  firewall: wan_drop={}  threat_ip_drop={}  quarantine_drop={}  egress_drop={}  killswitch_drop={}  exit_pass={}",
            u("wan_in_drop").saturating_add(u("wan_fwd_drop")),
            u("threat_ip_drop"),
            u("quarantine_drop"),
            u("egress_drop"),
            u("killswitch_drop"),
            u("exit_pass"),
        )?;
    }
    Ok(())
}

async fn run_exit(sock: &Path, sub: EdgeExitCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match sub {
        EdgeExitCommand::Ls { json } => {
            let val = call_edge_json(sock, Req::EdgeStatus(wire::EdgeStatus {})).await?;
            if json {
                let exits = val.get("exits").unwrap_or(&Value::Null);
                writeln!(out, "{}", serde_json::to_string_pretty(exits)?)?;
                return Ok(());
            }
            let Some(arr) = val.get("exits").and_then(Value::as_array) else {
                writeln!(out, "No configured exits.")?;
                return Ok(());
            };
            if arr.is_empty() {
                writeln!(out, "No configured exits.")?;
                return Ok(());
            }
            for item in arr {
                let target = item.get("target").and_then(Value::as_str).unwrap_or("-");
                let iface = item.get("interface").and_then(Value::as_str).unwrap_or("-");
                let active = item.get("active").and_then(Value::as_bool).unwrap_or(false);
                let pinned = item.get("pinned").and_then(Value::as_bool).unwrap_or(false);
                let healthy = item.get("healthy").and_then(Value::as_bool).unwrap_or(false);
                let rtt = item
                    .get("rtt_ms")
                    .and_then(Value::as_u64)
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms}ms"));
                let marker = if active { "*" } else { " " };
                let pin_tag = if pinned { " [pinned]" } else { "" };
                writeln!(
                    out,
                    "{marker} {:<24} if={:<8} healthy={:<5} rtt={}{pin_tag}",
                    printable(target),
                    printable(iface),
                    healthy,
                    rtt
                )?;
            }
            Ok(())
        }
        EdgeExitCommand::Select { target, auto } => {
            let chosen = if auto {
                String::from("auto")
            } else {
                target.unwrap_or_else(|| String::from("auto"))
            };
            let val =
                call_edge_json(sock, Req::EdgeExitSelect(wire::EdgeExitSelect { target: chosen })).await?;
            writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
            Ok(())
        }
    }
}

async fn run_fail_mode(sock: &Path, args: &EdgeFailModeArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let ttl_s = args.ttl.map(crate::args::BanTtl::secs).unwrap_or(0);
    let val = call_edge_json(
        sock,
        Req::EdgeFailMode(wire::EdgeFailMode {
            mode: args.mode.clone(),
            ttl_s,
        }),
    )
    .await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

async fn run_threats(sock: &Path, args: &EdgeThreatsArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let val = call_edge_json(
        sock,
        Req::EdgeThreats(wire::EdgeThreats {
            limit: args.limit,
            min_severity: args.severity.clone().unwrap_or_default(),
            client_ip: String::new(),
        }),
    )
    .await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
        return Ok(());
    }
    let Some(events) = val.get("events").and_then(Value::as_array) else {
        writeln!(out, "No threat events recorded.")?;
        return Ok(());
    };
    if events.is_empty() {
        writeln!(out, "No threat events recorded.")?;
        return Ok(());
    }
    for ev in events {
        let sev = ev.get("severity").and_then(Value::as_str).unwrap_or("-");
        let kind = ev.get("kind").and_then(Value::as_str).unwrap_or("-");
        let client = ev.get("client_ip").and_then(Value::as_str).unwrap_or("-");
        let target = ev.get("target").and_then(Value::as_str).unwrap_or("-");
        let action = ev.get("action").and_then(Value::as_str).unwrap_or("-");
        writeln!(
            out,
            "[{:<8}] {:<18} client={:<15} target={} action={}",
            printable(sev),
            printable(kind),
            printable(client),
            printable(target),
            printable(action),
        )?;
    }
    Ok(())
}

async fn run_clients(sock: &Path, args: &EdgeClientsArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let val = call_edge_json(sock, Req::EdgeClients(wire::EdgeClients { limit: args.limit })).await?;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
        return Ok(());
    }
    let Some(clients) = val.get("clients").and_then(Value::as_array) else {
        writeln!(out, "No LAN clients observed yet.")?;
        return Ok(());
    };
    if clients.is_empty() {
        writeln!(out, "No LAN clients observed yet.")?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<16} {:>6} {:>8} {:>8} {:>10}  QUARANTINE",
        "CLIENT", "SCORE", "DNS", "ADS", "THREATS"
    )?;
    for c in clients {
        let ip = c.get("ip").and_then(Value::as_str).unwrap_or("-");
        let score = c.get("score").and_then(Value::as_u64).unwrap_or(0);
        let dns = c.get("dns_queries").and_then(Value::as_u64).unwrap_or(0);
        let ads = c.get("ads_blocked").and_then(Value::as_u64).unwrap_or(0);
        let threats = c.get("threats_blocked").and_then(Value::as_u64).unwrap_or(0);
        let quar = c.get("quarantined").and_then(Value::as_bool).unwrap_or(false);
        writeln!(
            out,
            "{:<16} {:>6} {:>8} {:>8} {:>10}  {}",
            printable(ip),
            score,
            dns,
            ads,
            threats,
            if quar { "QUARANTINED" } else { "ok" }
        )?;
    }
    Ok(())
}

async fn run_dns(sock: &Path, sub: EdgeDnsCommand, out: &mut impl Write) -> anyhow::Result<()> {
    let req = match sub {
        EdgeDnsCommand::Stats => wire::EdgeDnsCmd {
            action: String::from("stats"),
            domain: String::new(),
            pause_s: 0,
        },
        EdgeDnsCommand::Pause { ttl } => wire::EdgeDnsCmd {
            action: String::from("pause"),
            domain: String::new(),
            pause_s: ttl.secs(),
        },
        EdgeDnsCommand::Resume => wire::EdgeDnsCmd {
            action: String::from("resume"),
            domain: String::new(),
            pause_s: 0,
        },
        EdgeDnsCommand::Allow { domain } => wire::EdgeDnsCmd {
            action: String::from("allow"),
            domain,
            pause_s: 0,
        },
        EdgeDnsCommand::Block { domain } => wire::EdgeDnsCmd {
            action: String::from("block"),
            domain,
            pause_s: 0,
        },
        EdgeDnsCommand::Unallow { domain } => wire::EdgeDnsCmd {
            action: String::from("unallow"),
            domain,
            pause_s: 0,
        },
        EdgeDnsCommand::Unblock { domain } => wire::EdgeDnsCmd {
            action: String::from("unblock"),
            domain,
            pause_s: 0,
        },
    };
    let val = call_edge_json(sock, Req::EdgeDnsCmd(req)).await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

async fn run_quarantine(sock: &Path, args: &EdgeQuarantineArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let val = call_edge_json(
        sock,
        Req::EdgeQuarantine(wire::EdgeQuarantine {
            client_ip: args.ip.to_string(),
            active: true,
            ttl_s: args.ttl.map(crate::args::BanTtl::secs).unwrap_or(0),
            reason: String::from("operator CLI"),
        }),
    )
    .await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

async fn run_unquarantine(
    sock: &Path,
    args: &EdgeUnquarantineArgs,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let val = call_edge_json(
        sock,
        Req::EdgeQuarantine(wire::EdgeQuarantine {
            client_ip: args.ip.to_string(),
            active: false,
            ttl_s: 0,
            reason: String::from("operator CLI"),
        }),
    )
    .await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

async fn run_bypass(sock: &Path, sub: EdgeBypassCommand, out: &mut impl Write) -> anyhow::Result<()> {
    let req = match sub {
        EdgeBypassCommand::Add { target } => wire::EdgeBypass {
            action: String::from("add"),
            target,
            reason: String::from("operator CLI"),
        },
        EdgeBypassCommand::Rm { target } => wire::EdgeBypass {
            action: String::from("rm"),
            target,
            reason: String::new(),
        },
        EdgeBypassCommand::Ls => wire::EdgeBypass {
            action: String::from("ls"),
            target: String::new(),
            reason: String::new(),
        },
    };
    let val = call_edge_json(sock, Req::EdgeBypass(req)).await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

async fn run_feeds(sock: &Path, sub: EdgeFeedsCommand, out: &mut impl Write) -> anyhow::Result<()> {
    let action = match sub {
        EdgeFeedsCommand::Status => "status",
        EdgeFeedsCommand::Reload => "reload",
    };
    let val = call_edge_json(
        sock,
        Req::EdgeFeedsCmd(wire::EdgeFeedsCmd {
            action: action.to_owned(),
        }),
    )
    .await?;
    writeln!(out, "{}", serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

fn run_ext(sub: EdgeExtCommand, out: &mut impl Write) -> anyhow::Result<()> {
    match sub {
        EdgeExtCommand::Add {
            name,
            conf,
            state_dir,
        } => {
            let text = Zeroizing::new(
                std::fs::read_to_string(&conf)
                    .with_context(|| format!("reading WireGuard config {}", conf.display()))?,
            );
            let (profile, secret) = import_wireguard_conf(&name, &text)
                .with_context(|| format!("parsing WireGuard config {}", conf.display()))?;
            save_external_wg_secret(&state_dir, &profile.name, &secret)
                .with_context(|| format!("saving external key for {}", profile.name))?;
            let mut settings = EdgeSettings::load(&state_dir).unwrap_or_default();
            settings.ext_exits.retain(|e| e.name != profile.name);
            let summary = format!(
                "Added external exit ext:{} (endpoint={}, addr={}/32, peer={}).\n\
                 Private key sealed at {}/ext-exits/{}.key (0600).",
                printable(&profile.name),
                printable(&profile.endpoint),
                profile.address_v4,
                profile.peer_public_key,
                state_dir.display(),
                printable(&profile.name),
            );
            settings.ext_exits.push(ExternalExitProfile { ..profile });
            settings
                .save(&state_dir)
                .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
            writeln!(out, "{summary}")?;
            Ok(())
        }
        EdgeExtCommand::Rm { name, state_dir } => {
            let mut settings = EdgeSettings::load(&state_dir).unwrap_or_default();
            let before = settings.ext_exits.len();
            settings.ext_exits.retain(|e| e.name != name);
            delete_external_wg_secret(&state_dir, &name)
                .with_context(|| format!("deleting key for {name}"))?;
            settings
                .save(&state_dir)
                .with_context(|| format!("saving edge.json in {}", state_dir.display()))?;
            if settings.ext_exits.len() < before {
                writeln!(out, "Removed external exit ext:{}.", printable(&name))?;
            } else {
                writeln!(out, "External exit ext:{} was not configured.", printable(&name))?;
            }
            Ok(())
        }
        EdgeExtCommand::Ls { state_dir } => {
            let settings = EdgeSettings::load(&state_dir).unwrap_or_default();
            if settings.ext_exits.is_empty() {
                writeln!(out, "No external WireGuard exits configured.")?;
                return Ok(());
            }
            for e in &settings.ext_exits {
                writeln!(
                    out,
                    "ext:{:<20} endpoint={:<26} addr={}/32  peer={}",
                    printable(&e.name),
                    printable(&e.endpoint),
                    e.address_v4,
                    e.peer_public_key,
                )?;
            }
            Ok(())
        }
    }
}

async fn call_edge_json(sock: &Path, req: Req) -> anyhow::Result<Value> {
    let mut client = LocalClient::connect(sock)
        .await
        .with_context(|| format!("connecting to agent socket {}", sock.display()))?;
    let reply = client
        .request(&wire::LocalRequest::from(req))
        .await
        .context("edge RPC failed")?;
    match reply.reply {
        Some(Reply::EdgeJson(body)) => {
            serde_json::from_str(&body.json).context("invalid JSON returned by hopakd edge RPC")
        }
        Some(Reply::Notice(n)) => bail!("{}", printable(&n.text)),
        other => bail!("unexpected reply from hopakd: {other:?}"),
    }
}

fn parse_cidr_arg(text: &str) -> anyhow::Result<IpNet> {
    let Some((addr_s, len_s)) = text.split_once('/') else {
        let v4: Ipv4Addr = text
            .parse()
            .with_context(|| format!("invalid CIDR or IPv4 address: {text:?}"))?;
        return Ok(IpNet::from(v4));
    };
    let addr: IpAddr = addr_s
        .parse()
        .with_context(|| format!("invalid IP address in CIDR {text:?}"))?;
    let len: u8 = len_s
        .parse()
        .with_context(|| format!("invalid prefix length in CIDR {text:?}"))?;
    IpNet::new(addr, len).with_context(|| format!("invalid CIDR {text:?}"))
}
