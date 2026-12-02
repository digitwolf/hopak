//! `wgmesh doctor` and `wgmesh setup --ufw --nm` (DESIGN.md sections 11.1 and 15.5).
//!
//! The checks themselves are `wgmesh-host`'s, which read and judge and change nothing. `setup` prints the
//! exact commands and the exact file those values give, and carries them out only after an interactive yes,
//! or with `--yes`; without a terminal to ask on it refuses.

use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, bail};
use serde_json::Value;
use wgmesh_core::DeviceId;
use wgmesh_host::doctor::{self, AgentForwarding, Finding, Status, UfwNeeds, UfwRule, UfwStatus};
use wgmesh_host::setup::{self, SetupCommand};
use wgmesh_host::{LinuxHost, Nft, Proc, read_nft_table, read_ufw_status};
use wgmesh_proto::Roles;

use crate::args::SetupArgs;

/// What the agent's status says about the node's roles, ports and forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeFacts {
    /// The node's roles in the roster.
    pub roles: Roles,
    /// The port of `wgm-gw0`.
    pub gw_port: u16,
    /// What the agent does with the forwarding flags: whether it sets them, which a gateway's agent does
    /// on a kernel with `force_forwarding`, and how often it found them reset since it started (DESIGN.md
    /// sections 6.7 and 9.2).
    pub forwarding: AgentForwarding,
}

impl NodeFacts {
    /// Reads the roles, the gateway port and the forwarding from the status document: the agent forwards
    /// when its status wants flags on and does not refuse them.
    pub fn from_status(status: &Value) -> Self {
        let node = &status["node"];
        let roles = node["roles_bits"]
            .as_u64()
            .and_then(|bits| u32::try_from(bits).ok())
            .and_then(|bits| Roles::try_from(bits).ok())
            .unwrap_or(Roles::NONE);
        let gw_port = node["gw_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(51_820);
        let forwarding = &status["forwarding"];
        let wants = forwarding["wanted"]
            .as_array()
            .is_some_and(|wanted| !wanted.is_empty());
        Self {
            roles,
            gw_port,
            forwarding: AgentForwarding {
                forwards: wants && forwarding["refused"].is_null(),
                resets: forwarding["resets"].as_u64().unwrap_or(0),
                faults: forwarding["faults"]
                    .as_array()
                    .is_some_and(|faults| !faults.is_empty()),
            },
        }
    }

    /// The ufw rules these roles need: a gateway's agent forwards between its devices from milestone 2, and
    /// ufw must let it (DESIGN.md section 11.1); the relay forwards from milestone 3; no inbound direct paths
    /// yet (the hub has no static endpoint).
    pub fn ufw_rules(self) -> Vec<UfwRule> {
        doctor::ufw_rules(UfwNeeds {
            roles: self.roles,
            inbound_wg_port: None,
            gateway_port: self.gw_port,
            forwarding: self.forwarding.forwards,
            relay_forwarding: false,
        })
    }
}

/// The findings of the host checks.
pub async fn host_findings(facts: NodeFacts) -> Vec<Finding> {
    let proc = Proc::default();
    let mut findings = Vec::new();
    match proc.kernel_release() {
        Ok(release) => findings.push(doctor::kernel(&release, facts.roles)),
        Err(error) => findings.push(unknown(doctor::Check::Kernel, &format!("{error}"))),
    }
    findings.push(doctor::forwarding(
        &proc.forwarding(&[DeviceId::Mesh, DeviceId::Gateway]),
        facts.forwarding,
    ));
    match read_ufw_status(Path::new("ufw")).await {
        Ok(status) => findings.push(doctor::ufw(&status, &facts.ufw_rules())),
        Err(error) => findings.push(unknown(doctor::Check::Ufw, &format!("{error}"))),
    }
    match read_nft_table(&Nft::default()).await {
        Ok(table) => findings.push(doctor::nft_table(table)),
        Err(error) => findings.push(unknown(doctor::Check::NftTable, &format!("{error}"))),
    }
    findings.push(doctor::ipv6(proc.ipv6_disabled(DeviceId::Mesh)));
    match LinuxHost::connect(Nft::default()) {
        Ok((host, connection)) => {
            let connection = tokio::spawn(connection);
            match host.lan_addresses(None).await {
                Ok(addresses) => findings.push(doctor::lan_address(None, &addresses)),
                Err(error) => findings.push(unknown(doctor::Check::LanAddress, &format!("{error}"))),
            }
            drop(host);
            connection.abort();
        }
        Err(error) => findings.push(unknown(doctor::Check::LanAddress, &format!("{error}"))),
    }
    findings
}

fn unknown(check: doctor::Check, summary: &str) -> Finding {
    Finding {
        check,
        status: Status::Unknown,
        summary: summary.to_owned(),
        remedy: None,
    }
}

/// What the agent's status shows that `doctor` reports: the agent's own state, the coordinator, the cache
/// and spokes near expiry. Each line with its status.
pub fn agent_findings(status: &Value) -> Vec<(Status, String)> {
    let mut lines = Vec::new();
    let coord = &status["coordinator"];
    if coord["connected"] == Value::Bool(true) {
        lines.push((Status::Ok, "coordinator: connected".to_owned()));
    } else {
        lines.push((
            Status::Warn,
            format!(
                "coordinator: not connected ({})",
                coord["last_error"].as_str().unwrap_or("-")
            ),
        ));
    }
    let cache = status
        .pointer("/cache/state")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let cache_status = if cache.starts_with("unreadable") {
        Status::Fail
    } else {
        Status::Ok
    };
    lines.push((cache_status, format!("cache: {cache}")));
    if let Some(error) = status["apply_error"].as_str() {
        lines.push((Status::Fail, format!("interfaces: {error}")));
    }
    let forwarding = &status["forwarding"];
    if let Some(flag) = forwarding["refused"].as_str() {
        lines.push((
            Status::Fail,
            format!(
                "forwarding: refused: the kernel has no {flag} (Linux 6.17 or later), so the agent sets no \
                 forwarding flag; devices reach past the gateway only as the host's own switches allow \
                 (DESIGN.md section 6.7)"
            ),
        ));
    }
    for fault in forwarding["faults"].as_array().into_iter().flatten() {
        lines.push((
            Status::Fail,
            format!("forwarding: {}", fault.as_str().unwrap_or("-")),
        ));
    }
    if let Some(error) = status.pointer("/netmap/error").and_then(Value::as_str) {
        lines.push((Status::Fail, format!("netmap: {error}")));
    }
    for spoke in status["spokes"].as_array().into_iter().flatten() {
        let name = spoke["name"].as_str().unwrap_or("-");
        if spoke["expiry_soon"] == Value::Bool(true) {
            let days = spoke["days_left"].as_u64().unwrap_or(0);
            lines.push((
                Status::Warn,
                format!("device {name}: {days} day(s) left: renew it with wgmesh admin device renew {name}"),
            ));
        }
        if spoke["never_expires"] == Value::Bool(true) {
            lines.push((Status::Info, format!("device {name}: never expires")));
        }
    }
    lines
}

/// What `setup` would do: the commands to run, in order, and the file to write first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    /// The `NetworkManager` drop-in, if asked for: its path and contents.
    pub file: Option<(&'static Path, &'static str)>,
    /// The commands, in order.
    pub commands: Vec<SetupCommand>,
}

/// The plan for `--ufw` and `--nm`, from what ufw shows and what the roles need.
pub fn setup_plan(args: SetupArgs, ufw: &UfwStatus, needed: &[UfwRule]) -> SetupPlan {
    let mut plan = SetupPlan {
        file: None,
        commands: Vec::new(),
    };
    if args.ufw {
        plan.commands.extend(setup::ufw_commands(ufw, needed));
    }
    if args.nm {
        let drop_in = setup::nm_drop_in();
        plan.file = Some((drop_in.path(), drop_in.contents()));
        plan.commands.push(drop_in.reload());
    }
    plan
}

/// Prints the plan and decides whether to carry it out: with `--yes` at once; otherwise only after `yes`
/// typed on a terminal, which `answer` reads. `interactive` says whether standard input is a terminal.
pub fn confirm(
    plan: &SetupPlan,
    args: SetupArgs,
    interactive: bool,
    answer: &mut impl BufRead,
    out: &mut impl Write,
) -> anyhow::Result<bool> {
    if plan.file.is_none() && plan.commands.is_empty() {
        writeln!(out, "nothing to do")?;
        return Ok(false);
    }
    writeln!(out, "wgmesh setup will:")?;
    if let Some((path, contents)) = plan.file {
        writeln!(out, "  write {}:", path.display())?;
        for line in contents.lines() {
            writeln!(out, "    {line}")?;
        }
    }
    for command in &plan.commands {
        writeln!(out, "  run: {command}")?;
    }
    if args.yes {
        return Ok(true);
    }
    if !interactive {
        bail!("no terminal to confirm on: run again with --yes to apply without asking");
    }
    write!(out, "apply? type yes: ")?;
    out.flush()?;
    let mut line = String::new();
    answer.read_line(&mut line)?;
    Ok(line.trim() == "yes")
}

/// Carries the plan out: the file, then each command; stops at the first that fails.
pub async fn apply(plan: &SetupPlan, out: &mut impl Write) -> anyhow::Result<()> {
    if let Some((path, contents)) = plan.file {
        std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
        writeln!(out, "wrote {}", path.display())?;
    }
    for command in &plan.commands {
        let Some((program, arguments)) = command.argv().split_first() else {
            continue;
        };
        let status = tokio::process::Command::new(program)
            .args(arguments)
            .status()
            .await
            .with_context(|| format!("running {command}"))?;
        if !status.success() {
            bail!("{command} failed: {status}");
        }
        writeln!(out, "ran: {command}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(ufw: bool, nm: bool, yes: bool) -> SetupArgs {
        SetupArgs { ufw, nm, yes }
    }

    fn hub() -> NodeFacts {
        NodeFacts {
            roles: Roles::ALL,
            gw_port: 51_820,
            forwarding: AgentForwarding::default(),
        }
    }

    #[test]
    fn the_plan_holds_the_exact_commands_of_wgmesh_host_and_the_drop_in() {
        let plan = setup_plan(
            args(true, true, false),
            &UfwStatus::Unreadable,
            &hub().ufw_rules(),
        );
        let commands: Vec<String> = plan.commands.iter().map(ToString::to_string).collect();
        assert_eq!(
            commands,
            [
                "ufw allow in on wgm0",
                "ufw allow 51820/udp",
                "ufw allow in on wgm-gw0",
                "systemctl reload NetworkManager",
            ]
        );
        let (path, contents) = plan.file.unwrap();
        assert_eq!(path, Path::new("/etc/NetworkManager/conf.d/90-wgmesh.conf"));
        assert!(contents.contains("unmanaged-devices=interface-name:wgm*"));
        let only_nm = setup_plan(
            args(false, true, false),
            &UfwStatus::Unreadable,
            &hub().ufw_rules(),
        );
        assert_eq!(only_nm.commands.len(), 1);
        let inactive = setup_plan(args(true, false, false), &UfwStatus::Inactive, &hub().ufw_rules());
        assert_eq!(inactive.commands, []);
        // A gateway whose agent forwards needs ufw to route between its devices; the relay's route is M3's.
        let forwarding = NodeFacts {
            forwarding: AgentForwarding {
                forwards: true,
                ..AgentForwarding::default()
            },
            ..hub()
        };
        let plan = setup_plan(
            args(true, false, false),
            &UfwStatus::Unreadable,
            &forwarding.ufw_rules(),
        );
        let commands: Vec<String> = plan.commands.iter().map(ToString::to_string).collect();
        assert_eq!(
            commands,
            [
                "ufw allow in on wgm0",
                "ufw allow 51820/udp",
                "ufw allow in on wgm-gw0",
                "ufw route allow in on wgm-gw0 out on wgm0",
                "ufw route allow in on wgm0 out on wgm-gw0",
            ]
        );
    }

    #[test]
    fn setup_applies_only_after_a_yes_on_a_terminal_or_with_the_flag() {
        let plan = setup_plan(
            args(true, false, false),
            &UfwStatus::Unreadable,
            &hub().ufw_rules(),
        );
        let mut out = Vec::new();
        let refused = confirm(&plan, args(true, false, false), false, &mut &b""[..], &mut out);
        assert!(refused.unwrap_err().to_string().contains("--yes"));
        let printed = String::from_utf8(out).unwrap();
        assert!(printed.contains("run: ufw allow in on wgm0"), "{printed}");

        let mut out = Vec::new();
        assert!(!confirm(&plan, args(true, false, false), true, &mut &b"no\n"[..], &mut out).unwrap());
        assert!(!confirm(&plan, args(true, false, false), true, &mut &b"y\n"[..], &mut out).unwrap());
        assert!(
            confirm(
                &plan,
                args(true, false, false),
                true,
                &mut &b"yes\n"[..],
                &mut out
            )
            .unwrap()
        );
        assert!(confirm(&plan, args(true, false, true), false, &mut &b""[..], &mut out).unwrap());
        let empty = setup_plan(args(false, false, false), &UfwStatus::Unreadable, &[]);
        assert!(!confirm(&empty, args(false, false, true), false, &mut &b""[..], &mut out).unwrap());
    }

    #[test]
    fn the_facts_come_from_the_status_document() {
        let status = serde_json::json!({ "node": { "roles_bits": 15, "gw_port": 40_000 } });
        assert_eq!(
            NodeFacts::from_status(&status),
            NodeFacts {
                roles: Roles::ALL,
                gw_port: 40_000,
                forwarding: AgentForwarding::default(),
            }
        );
        // A gateway's agent forwards and found its flags reset twice; one that refuses does not forward.
        let wanted = [
            "net.ipv4.conf.wgm0.forwarding",
            "net.ipv6.conf.wgm0.force_forwarding",
        ];
        let gateway = serde_json::json!({
            "node": { "roles_bits": 15 },
            "forwarding": { "wanted": wanted, "refused": null, "resets": 2 },
        });
        assert_eq!(
            NodeFacts::from_status(&gateway).forwarding,
            AgentForwarding {
                forwards: true,
                resets: 2,
                faults: false,
            }
        );
        let refused = serde_json::json!({
            "forwarding": {
                "wanted": wanted,
                "refused": "net.ipv6.conf.wgm0.force_forwarding",
                "faults": ["forwarding flag net.ipv4.conf.wgm-gw0.forwarding: writing /proc/sys/x"],
            },
        });
        assert!(!NodeFacts::from_status(&refused).forwarding.forwards);
        assert!(NodeFacts::from_status(&refused).forwarding.faults);
        let lines = agent_findings(&refused);
        let forwarding: Vec<&(Status, String)> = lines
            .iter()
            .filter(|(_, line)| line.starts_with("forwarding: "))
            .collect();
        assert_eq!(forwarding.len(), 2, "{lines:?}");
        assert!(
            forwarding.iter().all(|(status, _)| *status == Status::Fail),
            "{lines:?}"
        );
        assert!(
            forwarding[0].1.contains("net.ipv6.conf.wgm0.force_forwarding"),
            "{lines:?}"
        );
        let lines = agent_findings(&serde_json::json!({
            "coordinator": { "connected": false, "last_error": "refused" },
            "cache": { "state": "unreadable: accepting nothing" },
            "spokes": [{ "name": "phone-stock", "expiry_soon": true, "days_left": 3 }],
        }));
        assert!(
            lines
                .iter()
                .any(|(status, line)| *status == Status::Fail && line.starts_with("cache"))
        );
        assert!(
            lines
                .iter()
                .any(|(status, line)| *status == Status::Warn && line.contains("device renew phone-stock"))
        );
    }
}
