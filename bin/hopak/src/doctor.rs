//! `hopak doctor` and `hopak setup --ufw --nm` (DESIGN.md sections 11.1 and 15.5).
//!
//! The checks themselves are `hopak-host`'s, which read and judge and change nothing. `setup` prints the
//! exact commands and the exact file those values give, and carries them out only after an interactive yes,
//! or with `--yes`; without a terminal to ask on it refuses.
//!
//! From the agent's status it also says whether this computer finds the others by their mesh names, and what
//! to do when it does not (DESIGN.md section 7.4).
//!
//! On a gateway whose agent's status lists exit devices (DESIGN.md section 9.2, decision-log row 138),
//! `doctor` also judges the internet exit: the uplinks and their forwarding flags, table `inet hopak-exit`,
//! ufw's routed policy and route rules, and the forward chains of other tables; and `setup --ufw` offers the
//! route rule to each uplink. Without exit devices it reads nothing more and prints nothing new.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, bail};
use hopak_core::DeviceId;
use hopak_core::defense::{DefenseMode, NotrackPolicy};
use hopak_host::doctor::{
    self, AgentDefense, AgentExit, AgentForwarding, ExitHost, Finding, Flag, ForwardChains, NftTable, Status,
    UfwNeeds, UfwRule, UfwStatus,
};
use hopak_host::setup::{self, SetupCommand};
use hopak_host::{
    EXIT_TABLE, IfName, LinuxHost, Nft, NftError, Proc, UfwForwardPolicy, read_defense_host, read_exit_table,
    read_forward_chains, read_nft_table, read_ufw_forward_policy, read_ufw_status,
};
use hopak_proto::Roles;
use serde_json::Value;

use crate::args::SetupArgs;
use crate::defense::DefenseView;

/// ufw's defaults, where its routed policy is set (`DEFAULT_FORWARD_POLICY`).
const UFW_DEFAULTS: &str = "/etc/default/ufw";

/// What the agent's status says about the node's roles, ports, forwarding and internet exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeFacts {
    /// The node's roles in the roster.
    pub roles: Roles,
    /// The port of `hpk-gw0`.
    pub gw_port: u16,
    /// The port of `hpk0` once the node is in a mesh: other members reach it there directly, the coordinator
    /// host's at the local endpoints a join token names (decision-log row 139).
    pub wg_port: Option<u16>,
    /// What the agent does with the forwarding flags: whether it sets them, which a gateway's agent does
    /// on a kernel with `force_forwarding`, and how often it found them reset since it started (DESIGN.md
    /// sections 6.7 and 9.2).
    pub forwarding: AgentForwarding,
    /// The internet exit of a gateway (DESIGN.md section 9.2, row 138): how many exit devices it has, its
    /// uplinks and the uplink flags the agent owns and found on. No exit device on any other node, and
    /// from an agent that predates the exit.
    pub exit: AgentExit,
    /// Adaptive UDP port defense posture reported by the agent (`designs/udp-port-defense-firewall.md`
    /// section 3.3); `None` when absent from status JSON.
    pub defense: Option<AgentDefense>,
}

impl NodeFacts {
    /// Reads the roles, the gateway port, the forwarding and the internet exit from the status document:
    /// the agent forwards when its status wants flags on and does not refuse them.
    pub fn from_status(status: &Value) -> Self {
        let node = &status["node"];
        let roles = node["roles_bits"]
            .as_u64()
            .and_then(|bits| u32::try_from(bits).ok())
            .and_then(|bits| Roles::try_from(bits).ok())
            .unwrap_or(Roles::NONE);
        let gw_port = node["gateway_port"]
            .as_u64()
            .or_else(|| node["gw_port"].as_u64())
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(51_823);
        let wg_port = node["mesh_port"]
            .as_u64()
            .or_else(|| node["wg_port"].as_u64())
            .and_then(|port| u16::try_from(port).ok())
            .filter(|_| node["initialised"] == Value::Bool(true));
        let forwarding = &status["forwarding"];
        let wants = forwarding["wanted"]
            .as_array()
            .is_some_and(|wanted| !wanted.is_empty());
        Self {
            roles,
            gw_port,
            wg_port,
            forwarding: AgentForwarding {
                forwards: wants && forwarding["refused"].is_null(),
                resets: forwarding["resets"].as_u64().unwrap_or(0),
                faults: forwarding["faults"]
                    .as_array()
                    .is_some_and(|faults| !faults.is_empty()),
            },
            exit: agent_exit(&status["exit"]),
            defense: agent_defense(status, wg_port, gw_port, roles),
        }
    }

    /// The ufw rules these roles need: a gateway's agent forwards between its devices from milestone 2, and
    /// ufw must let it (DESIGN.md section 11.1); the relay forwards from milestone 3. A node in a mesh takes
    /// direct paths on `hpk0`'s port: a newcomer's join reaches the coordinator host at its local endpoints,
    /// and a member that a peer's handshake reaches after its own has gone quiet is reached there too
    /// (decision-log row 139). The internet exit's route rules are not among them: `doctor` judges them in
    /// its exit findings, and `setup` adds them ([`setup_rules`]).
    pub fn ufw_rules(&self) -> Vec<UfwRule> {
        doctor::ufw_rules(UfwNeeds {
            roles: self.roles,
            inbound_wg_port: self.wg_port,
            gateway_port: self.gw_port,
            forwarding: self.forwarding.forwards,
            relay_forwarding: false,
        })
    }
}

/// What the agent's status says of the internet exit (DESIGN.md section 9.2, row 138), as `doctor` judges
/// it, from the status's `exit` object:
///
/// - `spokes`: how many exit devices the gateway forwards for;
/// - `uplinks`: the interface names, those that are none left out; `None` when the status names none, when
///   no name in a list that has some is an interface name, and when the last read of the default route
///   failed and the one before found none, so that `doctor` does not claim a default route is missing;
/// - from `flags`, which an agent without devices leaves null: the flags it owns and found on, whether it
///   reports a fault and how often it found an owned flag reset.
fn agent_exit(exit: &Value) -> AgentExit {
    let interfaces = |list: &Value| -> Vec<IfName> {
        list.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|name| IfName::new(name).ok())
            .collect()
    };
    let uplinks = exit["uplinks"].as_array().and_then(|listed| {
        let uplinks = interfaces(&exit["uplinks"]);
        let unknown = if listed.is_empty() {
            !exit["uplinks_error"].is_null()
        } else {
            uplinks.is_empty()
        };
        (!unknown).then_some(uplinks)
    });
    let flags = &exit["flags"];
    AgentExit {
        spokes: exit["spokes"].as_array().map(Vec::len).unwrap_or(0),
        uplinks,
        owned: interfaces(&flags["owned"]),
        found_on: interfaces(&flags["found_on"]),
        faults: flags["faults"]
            .as_array()
            .is_some_and(|faults| !faults.is_empty()),
        resets: flags["resets"].as_u64().unwrap_or(0),
    }
}

/// Extracts [`AgentDefense`] from `status["defense"]` for [`doctor::defense`]. Returns `None` when the
/// status document does not include a `defense` object.
fn agent_defense(status: &Value, wg_port: Option<u16>, gw_port: u16, roles: Roles) -> Option<AgentDefense> {
    let def = status.get("defense").filter(|val| val.is_object())?;
    let mode = def
        .get("mode")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<DefenseMode>().ok())
        .unwrap_or(DefenseMode::Enforce);
    let notrack = def
        .get("notrack")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<NotrackPolicy>().ok())
        .unwrap_or(NotrackPolicy::Auto);
    let mut ports: BTreeSet<u16> = def
        .get("active_ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .filter_map(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .collect();
    if ports.is_empty() {
        if let Some(p) = wg_port.filter(|&p| p != 0) {
            ports.insert(p);
        }
        if roles.contains(Roles::GATEWAY) && gw_port != 0 {
            ports.insert(gw_port);
        }
        for ptr in ["/tunnel/quic_port", "/tunnel/gw_quic_port"] {
            if let Some(p) = status
                .pointer(ptr)
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p != 0)
            {
                ports.insert(p);
            }
        }
    }
    Some(AgentDefense {
        mode,
        notrack,
        active_ports: ports.into_iter().collect(),
    })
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
    let ufw = read_ufw_status(Path::new("ufw")).await;
    match &ufw {
        Ok(status) => findings.push(doctor::ufw(status, &facts.ufw_rules())),
        Err(error) => findings.push(unknown(doctor::Check::Ufw, &format!("{error}"))),
    }
    if facts.exit.spokes > 0 {
        // ufw's error is the finding above; the exit's ufw finding then says that the rules cannot be read.
        let ufw_ref = ufw.as_ref().unwrap_or(&UfwStatus::Unreadable);
        findings.extend(exit_findings(&facts.exit, &proc, ufw_ref).await);
    }
    let nft = Nft::default();
    match read_nft_table(&nft).await {
        Ok(table) => findings.push(doctor::nft_table(table)),
        Err(error) => findings.push(unknown(doctor::Check::NftTable, &format!("{error}"))),
    }
    if let Some(agent_defense) = &facts.defense
        && agent_defense.mode != DefenseMode::Off
    {
        let ufw_ref = ufw.as_ref().unwrap_or(&UfwStatus::Unreadable);
        match read_defense_host(&nft).await {
            Ok(host) => findings.extend(doctor::defense(agent_defense, &host, ufw_ref)),
            Err(error) => findings.push(unknown(doctor::Check::Defense, &format!("{error}"))),
        }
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

/// The internet exit's findings (DESIGN.md section 9.2, row 138), for a gateway with exit devices: the host
/// is read for them here, and `hopak-host` judges ([`doctor::exit`]). An uplink flag that cannot be read
/// counts as missing. An `nft` that fails for another reason than a lack of privilege, or than its absence,
/// is judged as one that cannot list table `inet hopak-exit`, and as one that prints no list of chains, as
/// an `nft` built without JSON does; a finding after the others then gives its error.
async fn exit_findings(agent: &AgentExit, proc: &Proc, ufw: &UfwStatus) -> Vec<Finding> {
    let nft = Nft::default();
    let flags: BTreeMap<IfName, Flag> = agent
        .uplinks
        .iter()
        .flatten()
        .map(|&uplink| (uplink, proc.uplink_forwarding(uplink).unwrap_or(Flag::Missing)))
        .collect();
    let mut failed = Vec::new();
    let table = read_exit_table(&nft).await.unwrap_or_else(|error| {
        failed.push(nft_failed(&format!("listing table {EXIT_TABLE}"), error));
        NftTable::Unreadable
    });
    let chains = read_forward_chains(&nft).await.unwrap_or_else(|error| {
        failed.push(nft_failed("listing the forward chains", error));
        ForwardChains::Unparsable
    });
    let host = ExitHost {
        flags,
        table,
        forward_policy: forward_policy().await,
        chains,
    };
    let mut findings = doctor::exit(agent, &host, ufw);
    findings.extend(failed);
    findings
}

/// The exit's finding for an `nft` that failed at `what`, with its whole error.
fn nft_failed(what: &str, error: NftError) -> Finding {
    unknown(
        doctor::Check::Exit,
        &format!("{what}: {:#}", anyhow::Error::new(error)),
    )
}

/// ufw's routed policy, `DEFAULT_FORWARD_POLICY` in `/etc/default/ufw`, read off the runtime's thread;
/// `None` when it cannot be read or names none.
async fn forward_policy() -> Option<UfwForwardPolicy> {
    tokio::task::spawn_blocking(|| read_ufw_forward_policy(Path::new(UFW_DEFAULTS)))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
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
    let uninitialised = status.pointer("/node/initialised") == Some(&Value::Bool(false));
    let coord = &status["coordinator"];
    if uninitialised {
        lines.push((
            Status::Info,
            "mesh: no network configured yet (create a hub with \
             `sudo hopak admin init --name hub --endpoint <host>`, or join one with `sudo hopak join`)"
                .to_owned(),
        ));
    } else if coord["connected"] == Value::Bool(true) {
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
    // The internet exit (DESIGN.md section 9.2, row 138): a failed read of the default route, whose last
    // good names the agent keeps, and what the agent could not do with the uplink flags, its record of them
    // and table inet hopak-exit, which the exit finding of the host checks points to.
    let exit = &status["exit"];
    if let Some(error) = exit["uplinks_error"].as_str() {
        lines.push((
            Status::Warn,
            format!("exit: cannot read the default route: {error}"),
        ));
    }
    for fault in exit
        .pointer("/flags/faults")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        lines.push((Status::Fail, format!("exit: {}", fault.as_str().unwrap_or("-"))));
    }
    lines.extend(dns_findings(&status["dns"]));
    lines.extend(defense_agent_findings(&status["defense"]));
    lines.extend(spv_agent_findings(status));
    if status.pointer("/tunnel/custom_roots_enabled") == Some(&Value::Bool(true)) {
        let mode = status
            .pointer("/tunnel/ca_trust")
            .and_then(Value::as_str)
            .unwrap_or("custom");
        lines.push((
            Status::Warn,
            format!("ca trust: non-default custom root CA anchors enabled ({mode})"),
        ));
    }
    for spoke in status["spokes"].as_array().into_iter().flatten() {
        let name = spoke["name"].as_str().unwrap_or("-");
        if spoke["expiry_soon"] == Value::Bool(true) {
            let days = spoke["days_left"].as_u64().unwrap_or(0);
            lines.push((
                Status::Warn,
                format!("device {name}: {days} day(s) left: renew it with hopak admin device renew {name}"),
            ));
        }
        if spoke["never_expires"] == Value::Bool(true) {
            lines.push((Status::Info, format!("device {name}: never expires")));
        }
    }
    lines
}

/// What `doctor` says of mesh names (DESIGN.md section 7.4, decision-log rows 147 and 148), from the
/// status's `dns`: nothing before the node holds a roster, or from an agent that predates mesh DNS; then
/// whether the agent answers on its mesh addresses and whether systemd-resolved asks it, in plain words
/// with what to do.
fn dns_findings(dns: &Value) -> Vec<(Status, String)> {
    let Some(suffix) = dns["suffix"].as_str() else {
        return Vec::new();
    };
    let example = format!("<name>.{suffix}");
    let mut lines = Vec::new();
    for fault in dns["bind_errors"].as_array().into_iter().flatten() {
        let held = fault["holder"]
            .as_str()
            .map_or_else(String::new, |holder| format!(", held by {holder}"));
        lines.push((
            Status::Fail,
            format!(
                "mesh names: the agent cannot answer on {} ({}{held}). Tip: another DNS server may use port \
                 53 on every address; have it listen on its own addresses only, then restart hopakd",
                fault["address"].as_str().unwrap_or("-"),
                fault["error"].as_str().unwrap_or("-"),
            ),
        ));
    }
    let listening = dns["listen"].as_array().is_some_and(|listen| !listen.is_empty());
    let resolver = &dns["resolver"];
    match resolver["state"].as_str() {
        Some("set") => lines.push((
            Status::Ok,
            format!("mesh names: this computer finds the others as {example}, through systemd-resolved"),
        )),
        Some("absent") => lines.push((
            Status::Info,
            format!(
                "mesh names: this computer has no systemd-resolved, so names like {example} do not work \
                 here; use the mesh addresses that hopak status shows. Tip: to have names, turn it on with \
                 sudo systemctl enable --now systemd-resolved"
            ),
        )),
        Some("failed") => lines.push((
            Status::Fail,
            format!(
                "mesh names: systemd-resolved did not take the agent's settings, so names like {example} do \
                 not work here: {}. The agent tries again every minute; resolvectl status hpk0 shows what \
                 systemd-resolved holds",
                resolver["error"].as_str().unwrap_or("-")
            ),
        )),
        Some("unmanaged") if listening => lines.push((
            Status::Info,
            format!(
                "mesh names: the agent answers {example} on its mesh addresses, but was started without \
                 --resolvectl, so this computer does not ask it. Tip: the packaged hopakd.service passes \
                 --resolvectl /usr/bin/resolvectl; add it to the unit's ExecStart if yours lacks it, then \
                 sudo systemctl daemon-reload and sudo systemctl restart hopakd"
            ),
        )),
        // A text from the agent, not an enum: `off` (nothing bound yet, which the netmap and interface lines
        // explain), `unmanaged` without a listener, and a state a newer agent adds say nothing here.
        _ => {}
    }
    lines
}

/// What `doctor` surfaces from the agent's `defense` status object: active Flood Mode and degraded
/// `nflog` telemetry. Nothing when absent.
fn defense_agent_findings(defense: &Value) -> Vec<(Status, String)> {
    let Some(view) = DefenseView::parse(defense) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if let Some(ports) = view.flood_ports_label() {
        lines.push((
            Status::Warn,
            format!(
                "defense: flood mode active on port(s) {ports} ({} active ban(s), {} dropped)",
                view.active_bans, view.total_drops
            ),
        ));
    }
    if view.nflog_active == Some(false) && view.mode != "off" {
        lines.push((
            Status::Warn,
            "defense: nflog group 88 telemetry is inactive (repeat-offender escalation degraded)".to_owned(),
        ));
    }
    lines
}

/// 3-Tier PKI & Security Posture Verification (SPV) diagnostics (`DESIGN.md` section 10.4, row 177).
fn spv_agent_findings(status: &Value) -> Vec<(Status, String)> {
    let Some(spv) = status.get("spv").filter(|v| v.is_object()) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let cert_mode = spv["cert_mode"].as_str().unwrap_or("self-issued");
    let three_tier = spv["three_tier"] == Value::Bool(true);
    let policy = &spv["policy"];
    let req_hw = policy["require_hardware_rot"] == Value::Bool(true);
    let req_att = policy["require_attestation"] == Value::Bool(true);
    let policy_label = match (req_hw, req_att) {
        (true, true) => "cnsa2-strict",
        (true, false) => "hardware-rot",
        (false, true) => "attested-only",
        (false, false) => "permissive",
    };
    let min_os = policy["min_os"].as_str().unwrap_or("");
    let min_os_note = if min_os.is_empty() {
        String::new()
    } else {
        format!(", min-os {min_os}")
    };
    if three_tier {
        lines.push((
            Status::Ok,
            format!("pki/spv: 3-tier owner-ca active, SPV policy {policy_label}{min_os_note}"),
        ));
    } else {
        lines.push((
            Status::Info,
            format!(
                "pki/spv: cert-mode {cert_mode} (not 3-tier owner-ca; bootstrap with \
                 `hopak admin quic-ca bootstrap`), SPV policy {policy_label}{min_os_note}"
            ),
        ));
    }
    let local = &spv["local"];
    let rot = local["rot"].as_str().unwrap_or("software");
    let att = local["attestation"].as_str().unwrap_or("self-reported");
    let host_tpm = local["host_tpm"] == Value::Bool(true);
    if host_tpm && rot == "software" {
        lines.push((
            Status::Info,
            format!("pki/spv custody: host TPM 2.0 detected, active tunnel key custody is {rot} ({att})"),
        ));
    } else {
        lines.push((
            Status::Ok,
            format!(
                "pki/spv custody: active tunnel key custody is {rot} ({att}, host-tpm {})",
                if host_tpm { "yes" } else { "no" }
            ),
        ));
    }
    let rejections = spv["rejections"].as_array().map(Vec::len).unwrap_or(0);
    if rejections > 0 {
        lines.push((
            Status::Warn,
            format!(
                "pki/spv: {rejections} peer handshake(s) rejected by SPV policy (run `hopak status` \
                 for per-peer violations and remediation)"
            ),
        ));
    }
    lines
}

/// The ufw rules `setup --ufw` offers: those of the node's roles and, on a gateway with exit devices, the
/// route rule from `hpk-gw0` to each uplink unless ufw's routed policy is `ACCEPT` (DESIGN.md sections 9.2
/// and 11.1, row 138). ufw's defaults are read only then.
pub async fn setup_rules(facts: &NodeFacts) -> Vec<UfwRule> {
    let mut rules = facts.ufw_rules();
    if wants_exit_rules(&facts.exit) {
        rules.extend(exit_rules(&facts.exit, forward_policy().await));
    }
    rules
}

/// Whether the internet exit may need ufw's route rules: there are exit devices and uplinks to route to.
fn wants_exit_rules(exit: &AgentExit) -> bool {
    exit.spokes > 0 && exit.uplinks.as_ref().is_some_and(|uplinks| !uplinks.is_empty())
}

/// The route rules of the internet exit under ufw's routed `policy` ([`doctor::exit_ufw_rules`]): none
/// without exit devices or uplinks, and none under `ACCEPT`.
fn exit_rules(exit: &AgentExit, policy: Option<UfwForwardPolicy>) -> Vec<UfwRule> {
    if !wants_exit_rules(exit) {
        return Vec::new();
    }
    doctor::exit_ufw_rules(exit.uplinks.as_deref().unwrap_or_default(), policy)
}

/// What `setup` would do: the commands to run, in order, the file to write first, and the rules it leaves
/// to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    /// The `NetworkManager` drop-in, if asked for: its path and contents.
    pub file: Option<(&'static Path, &'static str)>,
    /// The commands, in order.
    pub commands: Vec<SetupCommand>,
    /// The ufw rules it does not run: a route rule to an uplink whose name a shell reads otherwise, to be
    /// added by hand with the name quoted (DESIGN.md section 9.2).
    pub by_hand: Vec<UfwRule>,
}

/// The plan for `--ufw` and `--nm`, from what ufw shows and what the roles and the internet exit need
/// ([`setup_rules`]).
pub fn setup_plan(args: SetupArgs, ufw: &UfwStatus, needed: &[UfwRule]) -> SetupPlan {
    let mut plan = SetupPlan {
        file: None,
        commands: Vec::new(),
        by_hand: Vec::new(),
    };
    if args.ufw {
        plan.commands.extend(setup::ufw_commands(ufw, needed));
        plan.by_hand = setup::ufw_rules_by_hand(ufw, needed);
    }
    if args.nm {
        let drop_in = setup::nm_drop_in();
        plan.file = Some((drop_in.path(), drop_in.contents()));
        plan.commands.push(drop_in.reload());
    }
    plan
}

/// Prints the plan and decides whether to carry it out: with `--yes` at once; otherwise only after `yes`
/// typed on a terminal, which `answer` reads. `interactive` says whether standard input is a terminal. The
/// rules left to the user are printed after what it would do, and without anything to do, alone.
pub fn confirm(
    plan: &SetupPlan,
    args: SetupArgs,
    interactive: bool,
    answer: &mut impl BufRead,
    out: &mut impl Write,
) -> anyhow::Result<bool> {
    if plan.file.is_none() && plan.commands.is_empty() {
        by_hand(plan, out)?;
        if !args.ufw && !args.nm {
            writeln!(
                out,
                "nothing to do (pass --ufw, --nm, or both: e.g. `sudo hopak setup --ufw --nm`)"
            )?;
        } else {
            writeln!(out, "nothing to do")?;
        }
        return Ok(false);
    }
    writeln!(out, "hopak setup will:")?;
    if let Some((path, contents)) = plan.file {
        writeln!(out, "  write {}:", path.display())?;
        for line in contents.lines() {
            writeln!(out, "    {line}")?;
        }
    }
    for command in &plan.commands {
        writeln!(out, "  run: {command}")?;
    }
    by_hand(plan, out)?;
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

/// The rules of the plan that `setup` leaves to the user, each with a note to quote the uplink's name: its
/// name comes from the host and holds a character other than ASCII letters, digits, `_`, `.` and `-`, which
/// an interface name may (DESIGN.md section 9.2).
fn by_hand(plan: &SetupPlan, out: &mut impl Write) -> anyhow::Result<()> {
    if plan.by_hand.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "hopak setup leaves to you, since the name needs quoting for the shell:"
    )?;
    for rule in &plan.by_hand {
        match rule {
            UfwRule::RouteAllowOut { out: uplink, .. } => {
                writeln!(out, "  add: {rule} (quote {uplink} for the shell)")?;
            }
            UfwRule::AllowInOn(_) | UfwRule::AllowUdp(_) | UfwRule::RouteAllow { .. } => {
                writeln!(out, "  add: {rule}")?;
            }
        }
    }
    Ok(())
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
            wg_port: Some(51_821),
            forwarding: AgentForwarding::default(),
            exit: AgentExit::default(),
            defense: None,
        }
    }

    #[test]
    fn the_plan_holds_the_exact_commands_of_hopak_host_and_the_drop_in() {
        let plan = setup_plan(
            args(true, true, false),
            &UfwStatus::Unreadable,
            &hub().ufw_rules(),
        );
        let commands: Vec<String> = plan.commands.iter().map(ToString::to_string).collect();
        assert_eq!(
            commands,
            [
                "ufw allow in on hpk0",
                "ufw allow 51821/udp",
                "ufw allow 51820/udp",
                "ufw allow in on hpk-gw0",
                "systemctl reload NetworkManager",
            ]
        );
        let (path, contents) = plan.file.unwrap();
        assert_eq!(path, Path::new("/etc/NetworkManager/conf.d/90-hopak.conf"));
        assert!(contents.contains("unmanaged-devices=interface-name:hpk*"));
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
                "ufw allow in on hpk0",
                "ufw allow 51821/udp",
                "ufw allow 51820/udp",
                "ufw allow in on hpk-gw0",
                "ufw route allow in on hpk-gw0 out on hpk0",
                "ufw route allow in on hpk0 out on hpk-gw0",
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
        assert!(printed.contains("run: ufw allow in on hpk0"), "{printed}");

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
                wg_port: None,
                forwarding: AgentForwarding::default(),
                exit: AgentExit::default(),
                defense: None,
            }
        );
        // In a mesh, `hpk0`'s port is wanted open too.
        let member =
            serde_json::json!({ "node": { "initialised": true, "roles_bits": 0, "wg_port": 41_000 } });
        assert_eq!(NodeFacts::from_status(&member).wg_port, Some(41_000));
        let rules: Vec<String> = NodeFacts::from_status(&member)
            .ufw_rules()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(rules, ["ufw allow in on hpk0", "ufw allow 41000/udp"]);
        // A gateway's agent forwards and found its flags reset twice; one that refuses does not forward.
        let wanted = [
            "net.ipv4.conf.hpk0.forwarding",
            "net.ipv6.conf.hpk0.force_forwarding",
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
                "refused": "net.ipv6.conf.hpk0.force_forwarding",
                "faults": ["forwarding flag net.ipv4.conf.hpk-gw0.forwarding: writing /proc/sys/x"],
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
            forwarding[0].1.contains("net.ipv6.conf.hpk0.force_forwarding"),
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

    #[test]
    fn mesh_names_are_reported_in_plain_words() {
        let dns = |state: &str, extra: Value| {
            let mut dns = serde_json::json!({
                "suffix": "mesh.internal",
                "names": 2,
                "listen": ["100.80.7.1:53", "[fd5e:1c2b:3a49::1]:53"],
                "bind_errors": [],
                "resolver": { "state": state, "error": null },
            });
            if let (Some(dns), Some(extra)) = (dns.as_object_mut(), extra.as_object()) {
                dns.extend(extra.clone());
            }
            dns_findings(&dns)
        };
        let set = dns("set", Value::Null);
        assert_eq!(set.len(), 1, "{set:?}");
        assert_eq!(set[0].0, Status::Ok);
        assert!(set[0].1.contains("<name>.mesh.internal"), "{set:?}");
        let absent = dns("absent", Value::Null);
        assert_eq!(
            absent[0].0,
            Status::Info,
            "a host without systemd-resolved is no fault: {absent:?}"
        );
        assert!(absent[0].1.contains("no systemd-resolved"), "{absent:?}");
        assert!(
            absent[0].1.contains("systemctl enable --now systemd-resolved"),
            "{absent:?}"
        );
        let failed = dns(
            "failed",
            serde_json::json!({ "resolver": { "state": "failed", "error": "resolvectl dns hpk0 failed" } }),
        );
        assert_eq!(failed[0].0, Status::Fail);
        assert!(failed[0].1.contains("resolvectl dns hpk0 failed"), "{failed:?}");
        let held = dns(
            "off",
            serde_json::json!({
                "listen": [],
                "bind_errors": [{ "address": "100.80.7.1:53", "error": "Address in use", "holder": "uid 0" }],
            }),
        );
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].0, Status::Fail);
        assert!(
            held[0].1.contains("100.80.7.1:53") && held[0].1.contains("held by uid 0"),
            "{held:?}"
        );
        let unmanaged = dns("unmanaged", Value::Null);
        assert_eq!(unmanaged[0].0, Status::Info);
        assert!(
            unmanaged[0].1.contains("--resolvectl /usr/bin/resolvectl"),
            "{unmanaged:?}"
        );
        // Each line is one sentence run, without the indentation of a continued literal.
        for lines in [&set, &absent, &failed, &held, &dns("unmanaged", Value::Null)] {
            assert!(lines.iter().all(|(_, line)| !line.contains("  ")), "{lines:?}");
        }
        // Nothing before a roster, and nothing from an agent without mesh DNS.
        assert_eq!(dns_findings(&serde_json::json!({ "suffix": null })), []);
        assert_eq!(dns_findings(&Value::Null), []);
        assert!(
            agent_findings(
                &serde_json::json!({ "dns": { "suffix": "mesh.internal", "resolver": { "state": "set" } } })
            )
            .iter()
            .any(|(status, line)| *status == Status::Ok && line.starts_with("mesh names: ")),
        );
    }

    fn uplink(name: &str) -> IfName {
        IfName::new(name).unwrap()
    }

    /// The status of a hub whose agent drives devices, with the phone as its exit device, going out through
    /// `uplinks`, with the flags it owns and found on.
    fn exit_hub(uplinks: &Value, owned: &[&str], found_on: &[&str]) -> Value {
        serde_json::json!({
            "node": { "roles_bits": 15, "gw_port": 51_820, "node_id": 1 },
            "forwarding": { "wanted": ["net.ipv4.conf.hpk-gw0.forwarding"], "refused": null, "faults": [] },
            "exit": {
                "spokes": [{
                    "node_id": 20, "name": "phone", "v4": "100.80.7.20", "v6": "fd63:dcd:2966::14",
                }],
                "uplinks": uplinks, "uplinks_from": "read", "uplinks_error": null,
                "flags": {
                    "owned": owned, "found_on": found_on, "faults": [], "resets": 0,
                    "exit_table": !owned.is_empty(),
                },
            },
        })
    }

    /// `ufw status` of an active ufw with the rules of a hub whose agent forwards, in ufw's columns, and
    /// `extra` lines.
    fn active_ufw(extra: &[&str]) -> UfwStatus {
        let mut text = String::from(concat!(
            "Status: active\n\n",
            "To                         Action      From\n",
            "--                         ------      ----\n",
            "Anywhere on hpk0           ALLOW       Anywhere\n",
            "51820/udp                  ALLOW       Anywhere\n",
            "Anywhere on hpk-gw0        ALLOW       Anywhere\n",
            "Anywhere on hpk0           ALLOW FWD   Anywhere on hpk-gw0\n",
            "Anywhere on hpk-gw0        ALLOW FWD   Anywhere on hpk0\n",
        ));
        for line in extra {
            text.push_str(line);
            text.push('\n');
        }
        UfwStatus::parse(&text)
    }

    /// The host of a hub as the exit wants it: the flag on, table `inet hopak-exit` in force, ufw at
    /// `DROP`, no other forward chain.
    fn exit_host() -> ExitHost {
        ExitHost {
            flags: BTreeMap::from([(uplink("eth0"), Flag::On)]),
            table: NftTable::Present,
            forward_policy: Some(UfwForwardPolicy::Drop),
            chains: ForwardChains::Listed(Vec::new()),
        }
    }

    /// What the status says of the exit reaches `doctor` as the host crate's [`AgentExit`]: names that are
    /// no interface's left out, and no uplinks claimed when the agent cannot know them.
    #[test]
    fn the_exit_facts_come_from_the_status_document() {
        let facts = NodeFacts::from_status(&exit_hub(&serde_json::json!(["eth0"]), &["eth0"], &[]));
        assert_eq!(
            facts.exit,
            AgentExit {
                spokes: 1,
                uplinks: Some(vec![uplink("eth0")]),
                owned: vec![uplink("eth0")],
                found_on: Vec::new(),
                faults: false,
                resets: 0,
            }
        );
        let mut status = exit_hub(&serde_json::json!(["eth0", "hpk0", "wlan0"]), &[], &["eth0"]);
        status["exit"]["flags"]["faults"] = serde_json::json!(["uplink eth0: writing"]);
        status["exit"]["flags"]["resets"] = serde_json::json!(2);
        let exit = NodeFacts::from_status(&status).exit;
        assert_eq!(exit.uplinks, Some(vec![uplink("eth0"), uplink("wlan0")]));
        assert_eq!(exit.found_on, [uplink("eth0")]);
        assert!(exit.faults);
        assert_eq!(exit.resets, 2);

        // No default route; a failed read whose last good read found none, or none yet; no usable name.
        let uplinks = |uplinks: Value, error: Value| {
            let mut status = exit_hub(&uplinks, &[], &[]);
            status["exit"]["uplinks_error"] = error;
            NodeFacts::from_status(&status).exit.uplinks
        };
        let failed = serde_json::json!("reading the routes: refused");
        assert_eq!(uplinks(serde_json::json!([]), Value::Null), Some(Vec::new()));
        assert_eq!(uplinks(serde_json::json!([]), failed.clone()), None);
        assert_eq!(uplinks(Value::Null, failed.clone()), None);
        assert_eq!(uplinks(Value::Null, Value::Null), None);
        assert_eq!(uplinks(serde_json::json!(["hpk0", "lo"]), Value::Null), None);
        assert_eq!(
            uplinks(serde_json::json!(["eth0"]), failed),
            Some(vec![uplink("eth0")])
        );

        // An agent without devices, one without exit devices, and one from before the exit.
        let mut status = exit_hub(&serde_json::json!(["eth0"]), &[], &[]);
        status["exit"]["flags"] = Value::Null;
        let exit = NodeFacts::from_status(&status).exit;
        assert_eq!((exit.spokes, exit.owned, exit.faults), (1, Vec::new(), false));
        let none = serde_json::json!({
            "spokes": [], "uplinks": null, "uplinks_from": null, "uplinks_error": null, "flags": null,
        });
        let mut status = exit_hub(&Value::Null, &[], &[]);
        status["exit"] = none;
        assert_eq!(NodeFacts::from_status(&status).exit, AgentExit::default());
        status.as_object_mut().unwrap().remove("exit");
        assert_eq!(NodeFacts::from_status(&status).exit, AgentExit::default());
    }

    /// With the status of a hub, ufw routing by `DROP` and no route rule, the exit fails and prints the exact
    /// rule; ufw inactive while the agent owns the uplink's flag is a warning; without exit devices there is
    /// no exit check. The ufw check of the roles never asks for the exit's rule, which would report it twice.
    #[test]
    fn the_exit_findings_of_a_hub_from_its_status() {
        let facts = NodeFacts::from_status(&exit_hub(&serde_json::json!(["eth0"]), &["eth0"], &[]));
        assert!(
            !facts
                .ufw_rules()
                .iter()
                .any(|rule| matches!(rule, UfwRule::RouteAllowOut { .. })),
            "{:?}",
            facts.ufw_rules()
        );
        let findings = doctor::exit(&facts.exit, &exit_host(), &active_ufw(&[]));
        let ufw: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.summary.contains("ufw"))
            .collect();
        assert_eq!(ufw.len(), 1, "{findings:#?}");
        assert_eq!(ufw[0].check, doctor::Check::Exit);
        assert_eq!(ufw[0].status, Status::Fail);
        assert_eq!(
            ufw[0].summary,
            "ufw's routed policy is DROP and no route rule lets the exit out: missing: ufw route allow in on \
             hpk-gw0 out on eth0"
        );
        assert_eq!(ufw[0].remedy.as_deref(), Some("sudo hopak setup --ufw"));
        assert_eq!(doctor::worst(&findings), Status::Fail);
        // With the rule the exit is green.
        let routed = active_ufw(&["Anywhere on eth0           ALLOW FWD   Anywhere on hpk-gw0"]);
        let findings = doctor::exit(&facts.exit, &exit_host(), &routed);
        assert_eq!(doctor::worst(&findings), Status::Ok, "{findings:#?}");

        let findings = doctor::exit(&facts.exit, &exit_host(), &UfwStatus::Inactive);
        let inactive: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.summary.starts_with("ufw is inactive"))
            .collect();
        assert_eq!(inactive.len(), 1, "{findings:#?}");
        assert_eq!(inactive[0].status, Status::Warn);
        assert!(
            inactive[0].summary.contains(
                "ufw filters nothing that enters on eth0, whose forwarding flag the agent turned on"
            ),
            "{}",
            inactive[0].summary
        );

        // Without exit devices: no exit finding, whatever the host shows.
        let member = NodeFacts::from_status(&serde_json::json!({ "node": { "roles_bits": 15 } }));
        assert_eq!(doctor::exit(&member.exit, &exit_host(), &active_ufw(&[])), []);
        let mut granted_elsewhere = exit_hub(&Value::Null, &[], &[]);
        granted_elsewhere["exit"]["spokes"] = serde_json::json!([]);
        let facts = NodeFacts::from_status(&granted_elsewhere);
        assert_eq!(doctor::exit(&facts.exit, &exit_host(), &UfwStatus::Inactive), []);
    }

    /// An `nft` that fails for another reason than a lack of privilege gives its whole error, cause and all.
    #[test]
    fn an_nft_that_fails_gives_its_whole_error() {
        let error = NftError::Spawn {
            program: "nft".into(),
            source: std::io::Error::other("out of file descriptors"),
        };
        let finding = nft_failed(&format!("listing table {EXIT_TABLE}"), error);
        assert_eq!(
            (finding.check, finding.status, finding.summary.as_str()),
            (
                doctor::Check::Exit,
                Status::Unknown,
                "listing table inet hopak-exit: starting nft: out of file descriptors"
            )
        );
    }

    /// The agent's faults of the exit fail, as `doctor`'s exit finding points to them, and a failed read of
    /// the default route warns; neither appears without them.
    #[test]
    fn the_agents_exit_faults_and_a_failed_read_of_the_default_route_are_listed() {
        let mut status = exit_hub(&serde_json::json!(["eth0"]), &[], &[]);
        status["exit"]["flags"]["faults"] =
            serde_json::json!(["uplink eth0: writing /proc/sys/net/ipv4/conf/eth0/forwarding"]);
        status["exit"]["uplinks_error"] = serde_json::json!("reading the routes: refused");
        let lines = agent_findings(&status);
        let exit: Vec<&(Status, String)> = lines
            .iter()
            .filter(|(_, line)| line.starts_with("exit: "))
            .collect();
        assert_eq!(
            exit,
            [
                &(
                    Status::Warn,
                    "exit: cannot read the default route: reading the routes: refused".to_owned()
                ),
                &(
                    Status::Fail,
                    "exit: uplink eth0: writing /proc/sys/net/ipv4/conf/eth0/forwarding".to_owned()
                ),
            ]
        );
        let quiet = agent_findings(&exit_hub(&serde_json::json!(["eth0"]), &["eth0"], &[]));
        assert!(
            !quiet.iter().any(|(_, line)| line.starts_with("exit")),
            "{quiet:?}"
        );
    }

    /// `setup --ufw` offers the exit's route rule to each uplink unless ufw routes by `ACCEPT`, and leaves a
    /// rule for a name that needs quoting to the user, printed with a note, also when it runs nothing else.
    #[test]
    fn setup_offers_the_exits_route_rule_and_leaves_an_odd_name_to_the_user() {
        let facts = NodeFacts::from_status(&exit_hub(&serde_json::json!(["eth0"]), &["eth0"], &[]));
        let route = UfwRule::RouteAllowOut {
            from: DeviceId::Gateway,
            out: uplink("eth0"),
        };
        for policy in [None, Some(UfwForwardPolicy::Drop), Some(UfwForwardPolicy::Reject)] {
            assert_eq!(exit_rules(&facts.exit, policy), [route]);
        }
        assert_eq!(exit_rules(&facts.exit, Some(UfwForwardPolicy::Accept)), []);
        // No route rule without a default route, without uplinks known, without exit devices (even beside
        // uplinks the agent still names) and on a node without an exit.
        let mut ended = exit_hub(&serde_json::json!(["eth0"]), &["eth0"], &[]);
        ended["exit"]["spokes"] = serde_json::json!([]);
        for status in [
            exit_hub(&serde_json::json!([]), &[], &[]),
            exit_hub(&Value::Null, &[], &[]),
            ended,
            serde_json::json!({ "node": { "roles_bits": 15 } }),
        ] {
            assert_eq!(
                exit_rules(&NodeFacts::from_status(&status).exit, None),
                [],
                "{status}"
            );
        }

        let mut needed = facts.ufw_rules();
        needed.extend(exit_rules(&facts.exit, None));
        let plan = setup_plan(args(true, false, false), &active_ufw(&[]), &needed);
        let commands: Vec<String> = plan.commands.iter().map(ToString::to_string).collect();
        assert_eq!(commands, ["ufw route allow in on hpk-gw0 out on eth0"]);
        assert_eq!(plan.by_hand, []);
        let mut out = Vec::new();
        assert!(confirm(&plan, args(true, false, true), false, &mut &b""[..], &mut out).unwrap());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "hopak setup will:\n  run: ufw route allow in on hpk-gw0 out on eth0\n"
        );

        // An uplink whose name a shell reads otherwise is not run; it is printed with a note to quote it.
        let mut odd = exit_hub(&serde_json::json!(["eth0", "e$x"]), &["eth0", "e$x"], &[]);
        let exit = NodeFacts::from_status(&odd).exit;
        let mut needed = facts.ufw_rules();
        needed.extend(exit_rules(&exit, Some(UfwForwardPolicy::Drop)));
        let plan = setup_plan(args(true, false, false), &active_ufw(&[]), &needed);
        let commands: Vec<String> = plan.commands.iter().map(ToString::to_string).collect();
        assert_eq!(commands, ["ufw route allow in on hpk-gw0 out on eth0"]);
        let by_hand = concat!(
            "hopak setup leaves to you, since the name needs quoting for the shell:\n",
            "  add: ufw route allow in on hpk-gw0 out on e$x (quote e$x for the shell)\n",
        );
        let mut out = Vec::new();
        assert!(confirm(&plan, args(true, false, true), false, &mut &b""[..], &mut out).unwrap());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("hopak setup will:\n  run: ufw route allow in on hpk-gw0 out on eth0\n{by_hand}")
        );
        odd["exit"]["uplinks"] = serde_json::json!(["e$x"]);
        let exit = NodeFacts::from_status(&odd).exit;
        let mut needed = facts.ufw_rules();
        needed.extend(exit_rules(&exit, None));
        let plan = setup_plan(args(true, false, false), &active_ufw(&[]), &needed);
        assert_eq!(plan.commands, []);
        let mut out = Vec::new();
        assert!(!confirm(&plan, args(true, false, true), false, &mut &b""[..], &mut out).unwrap());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{by_hand}nothing to do\n")
        );
        // Only `--ufw` offers it.
        let plan = setup_plan(args(false, true, false), &active_ufw(&[]), &needed);
        assert_eq!(plan.by_hand, []);
    }

    #[test]
    fn defense_facts_and_agent_findings_surface_posture_and_warnings() {
        let status = serde_json::json!({
            "node": {
                "initialised": true,
                "roles_bits": 15,
                "wg_port": 51_821,
                "gw_port": 51_820,
            },
            "tunnel": {
                "backend": "quinn",
                "quic_port": 51_822,
                "gw_quic_port": 51_823,
            },
            "defense": {
                "mode": "enforce",
                "notrack": "always",
                "nflog_active": false,
                "flood_ports": [51_821],
                "active_bans": 4,
                "total_drops": 900,
            },
        });
        let facts = NodeFacts::from_status(&status);
        assert_eq!(
            facts.defense,
            Some(AgentDefense {
                mode: DefenseMode::Enforce,
                notrack: NotrackPolicy::Always,
                active_ports: vec![51_820, 51_821, 51_822, 51_823],
            })
        );

        let host = hopak_host::DefenseHost {
            raw_chains: NftTable::Present,
            fib_inet: hopak_host::KernelSupport::Supported,
            nflog: hopak_host::KernelSupport::Unsupported,
        };
        let ufw = UfwStatus::Active(Vec::new());
        let host_findings = doctor::defense(facts.defense.as_ref().unwrap(), &host, &ufw);
        assert!(
            host_findings.iter().any(|f| f.check == doctor::Check::Defense
                && f.status == Status::Warn
                && f.summary.contains("nfnetlink_log")),
            "{host_findings:?}"
        );
        assert!(
            host_findings.iter().any(|f| f.check == doctor::Check::Defense
                && f.status == Status::Warn
                && f.summary.contains("defense_notrack = always")),
            "{host_findings:?}"
        );

        let lines = agent_findings(&status);
        assert!(
            lines
                .iter()
                .any(|(st, line)| *st == Status::Warn && line.contains("flood mode active on port(s) 51821")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|(st, line)| *st == Status::Warn && line.contains("nflog group 88")),
            "{lines:?}"
        );
    }

    #[test]
    fn spv_agent_findings_report_pki_mode_tpm_custody_and_rejections() {
        let status = serde_json::json!({
            "node": { "initialised": true },
            "coordinator": { "connected": true },
            "cache": { "state": "loaded" },
            "spv": {
                "cert_mode": "self-issued",
                "three_tier": false,
                "policy": {
                    "require_hardware_rot": true,
                    "require_attestation": true,
                    "min_os": "ios>=18.0.0",
                },
                "local": {
                    "os": "linux:6.12.4",
                    "rot": "software",
                    "attestation": "self-reported",
                    "host_tpm": true,
                },
                "peers": [],
                "rejections": [
                    { "peer": "CAFEBABE", "violation": "missing posture", "at": 100 }
                ],
            },
        });
        let lines = agent_findings(&status);
        assert!(
            lines.iter().any(|(st, line)| *st == Status::Info
                && line.contains("quic-ca bootstrap")
                && line.contains("cnsa2-strict")
                && line.contains("ios>=18.0.0")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|(st, line)| *st == Status::Info
                && line.contains("host TPM 2.0 detected")
                && line.contains("software")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|(st, line)| *st == Status::Warn
                && line.contains("1 peer handshake(s) rejected by SPV policy")),
            "{lines:?}"
        );

        let three_tier_status = serde_json::json!({
            "node": { "initialised": true },
            "coordinator": { "connected": true },
            "cache": { "state": "loaded" },
            "spv": {
                "cert_mode": "owner-ca",
                "three_tier": true,
                "policy": {
                    "require_hardware_rot": true,
                    "require_attestation": false,
                    "min_os": "",
                },
                "local": {
                    "os": "linux:6.12.4",
                    "rot": "tpm2",
                    "attestation": "hardware-attested",
                    "host_tpm": true,
                },
                "peers": [],
                "rejections": [],
            },
        });
        let ok_lines = agent_findings(&three_tier_status);
        assert!(
            ok_lines.iter().any(|(st, line)| *st == Status::Ok
                && line.contains("3-tier owner-ca active")
                && line.contains("hardware-rot")),
            "{ok_lines:?}"
        );
        assert!(
            !ok_lines.iter().any(|(_, line)| line.contains("rejected by SPV")),
            "{ok_lines:?}"
        );
    }
}
