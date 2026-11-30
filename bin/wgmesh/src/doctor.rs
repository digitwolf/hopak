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
use wgmesh_host::doctor::{self, Finding, Status, UfwNeeds, UfwRule, UfwStatus};
use wgmesh_host::setup::{self, SetupCommand};
use wgmesh_host::{LinuxHost, Nft, Proc, read_nft_table, read_ufw_status};
use wgmesh_proto::Roles;

use crate::args::SetupArgs;

/// What the agent's status says about the node's roles and ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeFacts {
    /// The node's roles in the roster.
    pub roles: Roles,
    /// The port of `wgm-gw0`.
    pub gw_port: u16,
}

impl NodeFacts {
    /// Reads the roles and the gateway port from the status document.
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
        Self { roles, gw_port }
    }

    /// The ufw rules these roles need in milestone 1: no forwarding, no inbound direct paths (the hub has
    /// no static endpoint yet).
    pub fn ufw_rules(self) -> Vec<UfwRule> {
        doctor::ufw_rules(UfwNeeds {
            roles: self.roles,
            inbound_wg_port: None,
            gateway_port: self.gw_port,
            forwarding: false,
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
        false,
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
        lines.push((Status::Fail, format!("devices: {error}")));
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
                format!("spoke {name}: {days} day(s) left: wgmesh admin spoke renew {name}"),
            ));
        }
        if spoke["never_expires"] == Value::Bool(true) {
            lines.push((Status::Info, format!("spoke {name}: never expires")));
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
                gw_port: 40_000
            }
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
                .any(|(status, line)| *status == Status::Warn && line.contains("spoke renew phone-stock"))
        );
    }
}
