//! The checks of `hopak doctor` (DESIGN.md section 15.5), as pure functions from what was read on the host
//! and what the agent's status says to a [`Finding`].
//!
//! Reading is the work of [`Proc`](crate::Proc), [`read_ufw_status`](crate::read_ufw_status),
//! [`read_nft_table`](crate::read_nft_table) and
//! [`LinuxHost::lan_addresses`](crate::LinuxHost::lan_addresses), and for an internet exit of
//! [`read_ufw_forward_policy`](crate::read_ufw_forward_policy), [`read_exit_table`](crate::read_exit_table)
//! and [`read_forward_chains`](crate::read_forward_chains); judging is here, so every verdict is tested with
//! chosen inputs. Nothing here changes the host. The commands that would fix a finding come
//! from [`setup`](crate::setup), and the binary runs them after the user confirms.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use hopak_core::DeviceId;
use hopak_core::defense::{DefenseMode, NotrackPolicy};
use hopak_proto::Roles;
use serde_json::Value;

use crate::filter::TABLE;
use crate::probe::UfwForwardPolicy;
use crate::setup::{is_plain_word, offered};
use crate::uplink::{EXIT_TABLE, IfName};

/// The kernel version from which WireGuard is in the kernel.
const WIREGUARD_KERNEL: (u32, u32) = (5, 6);
/// The kernel version from which IPv6 has a per-interface `force_forwarding`, which the relay and gateway
/// roles need (DESIGN.md section 6.7).
const FORWARDING_KERNEL: (u32, u32) = (6, 17);

/// Which check a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// The kernel version for the node's roles.
    Kernel,
    /// The forwarding sysctls.
    Forwarding,
    /// The ufw rules the node's roles need.
    Ufw,
    /// Table `inet hopak`.
    NftTable,
    /// IPv6 on the mesh interface.
    Ipv6,
    /// The LAN address against the one recorded.
    LanAddress,
    /// A gateway's internet exit: its uplink and the uplink's forwarding flag, table `inet hopak-exit`,
    /// and the firewalls that judge its packets beside ours (DESIGN.md section 9.2, row 138).
    Exit,
    /// Pre-conntrack outer UDP port defense: `raw_prerouting`/`raw_output` chains, `nft_fib_inet` and
    /// `nfnetlink_log` kernel support, and `notrack` compatibility with ufw
    /// (`designs/udp-port-defense-firewall.md` §3.3).
    Defense,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Kernel => "kernel",
            Self::Forwarding => "forwarding",
            Self::Ufw => "ufw",
            Self::NftTable => "nft",
            Self::Ipv6 => "ipv6",
            Self::LanAddress => "lan address",
            Self::Exit => "exit",
            Self::Defense => "defense",
        })
    }
}

/// How a check came out, from good to bad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// As it should be.
    Ok,
    /// Worth knowing; nothing to do.
    Info,
    /// The check could not be made: what it needs could not be read.
    Unknown,
    /// Works, but not as the design wants.
    Warn,
    /// Something the node's roles need is missing or wrong.
    Fail,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::Info => "info",
            Self::Unknown => "cannot read",
            Self::Warn => "warn",
            Self::Fail => "fail",
        })
    }
}

/// One result of `hopak doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The check.
    pub check: Check,
    /// How it came out.
    pub status: Status,
    /// One line about what was found.
    pub summary: String,
    /// What would fix it, where something would: a command or the step to take.
    pub remedy: Option<String>,
}

impl Finding {
    fn new(check: Check, status: Status, summary: impl Into<String>) -> Self {
        Self {
            check,
            status,
            summary: summary.into(),
            remedy: None,
        }
    }

    fn remedy(mut self, remedy: impl Into<String>) -> Self {
        self.remedy = Some(remedy.into());
        self
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.check, self.status, self.summary)?;
        if let Some(remedy) = &self.remedy {
            write!(f, " ({remedy})")?;
        }
        Ok(())
    }
}

/// The kernel version against what the node's roles need: WireGuard in the kernel for every node, and for
/// the relay and gateway roles the per-interface IPv6 `force_forwarding` of Linux 6.17 (DESIGN.md section
/// 6.7), without which the agent refuses those roles.
pub fn kernel(release: &str, roles: Roles) -> Finding {
    let Some(version) = kernel_version(release) else {
        return Finding::new(
            Check::Kernel,
            Status::Unknown,
            format!("cannot read the kernel version {release:?}"),
        );
    };
    let (major, minor) = version;
    if version < WIREGUARD_KERNEL {
        return Finding::new(
            Check::Kernel,
            Status::Fail,
            format!("kernel {major}.{minor} has no WireGuard; hopak needs Linux 5.6 or later"),
        );
    }
    let forwards = roles.contains(Roles::RELAY) || roles.contains(Roles::GATEWAY);
    if forwards && version < FORWARDING_KERNEL {
        return Finding::new(
            Check::Kernel,
            Status::Fail,
            format!(
                "kernel {major}.{minor} lacks IPv6 force_forwarding, which the relay and gateway roles need"
            ),
        )
        .remedy("Linux 6.17 or later");
    }
    Finding::new(
        Check::Kernel,
        Status::Ok,
        format!("kernel {major}.{minor} serves this node's roles"),
    )
}

/// The major and minor number at the start of a kernel release such as `7.2.15-1-omarchy`.
fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor: String = parts.next()?.chars().take_while(char::is_ascii_digit).collect();
    Some((major, minor.parse().ok()?))
}

/// One sysctl flag as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flag {
    /// Set.
    On,
    /// Not set.
    Off,
    /// The file does not exist or could not be read.
    Missing,
}

/// The forwarding flags of the host (DESIGN.md sections 6.7 and 9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingFlags {
    /// `net.ipv4.ip_forward`.
    pub ipv4: Flag,
    /// `net.ipv6.conf.all.forwarding`.
    pub ipv6: Flag,
    /// The flags of each device's interface.
    pub interfaces: Vec<InterfaceForwarding>,
    /// The bridges of containers and virtual machines on the host, such as `docker0` or `virbr0`, sorted:
    /// their tools turn the host's own switches on, and need them.
    pub bridges: Vec<String>,
}

/// The forwarding flags of one interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceForwarding {
    /// The device.
    pub device: DeviceId,
    /// `net.ipv4.conf.<if>.forwarding`.
    pub ipv4: Flag,
    /// `net.ipv6.conf.<if>.force_forwarding`.
    pub ipv6_force: Flag,
}

/// What the agent's status says about the forwarding flags it keeps (DESIGN.md sections 6.7 and 9.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentForwarding {
    /// Whether the agent sets the forwarding flags of its interfaces: the node is a gateway, and the kernel
    /// has `force_forwarding`.
    pub forwards: bool,
    /// How often since it started the agent found one of its flags reset behind it and set it again.
    pub resets: u64,
    /// Whether the agent could not read or write one of its flags at its last try, as under a read-only
    /// `/proc/sys`: its status lists each fault.
    pub faults: bool,
}

/// The forwarding flags against what the agent does with them.
///
/// A node that does not forward (`agent.forwards` false) should have every flag off; M1's exit criterion 5
/// wants `ip_forward` at 0 on the hub. A flag that is on was set by something else, such as the interim
/// star, Docker or an earlier run of the agent while the node was a gateway; the forward chain's final drop
/// still keeps mesh and spoke traffic off the LAN (DESIGN.md section 8.3), so that is a warning.
///
/// A gateway's agent sets the flags of its interfaces (`agent.forwards` true). One that is off is a
/// failure: the agent could not write it (`agent.faults`), keeps it off while table `inet hopak` is not in
/// force, or it was reset behind the agent since its last look. With all of them on, the host's own
/// switches, `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`, are still a warning: the agent needs
/// neither, and with one on the host routes between all its interfaces. Flags that the agent had to set
/// again since it started (`agent.resets`) are a warning too, since something resets them (section 6.7).
///
/// Beside a bridge of containers or virtual machines (`flags.bridges`), `net.ipv4.ip_forward` at 1 is that
/// tool's and only noted, on either kind of node, with the IPv4 flags of the agent's interfaces, which the
/// switch turns on as it turns on every interface's (decision-log row 139). The IPv6 switch still warns:
/// such a tool turns it on only for a network with IPv6.
pub fn forwarding(flags: &ForwardingFlags, agent: AgentForwarding) -> Finding {
    if flags.ipv4 == Flag::Missing || flags.ipv6 == Flag::Missing {
        return Finding::new(
            Check::Forwarding,
            Status::Unknown,
            "cannot read the forwarding sysctls",
        );
    }
    // `net.ipv4.ip_forward` beside a bridge of containers or virtual machines is that tool's (row 139):
    // Docker, libvirt, LXD and Podman turn it on for their NAT. Writing it writes every interface's IPv4
    // flag too, the agent's among them, so those follow it and are the tool's as well. Such a tool turns
    // `net.ipv6.conf.all.forwarding` on only for a network with IPv6, which cannot be told from here, so
    // that switch is not put down to it.
    let ipv4_tools = bridge_tools(&flags.bridges).filter(|_| flags.ipv4 == Flag::On);
    let mut switches = Vec::new();
    if flags.ipv4 == Flag::On && ipv4_tools.is_none() {
        switches.push("net.ipv4.ip_forward".to_owned());
    }
    if flags.ipv6 == Flag::On {
        switches.push("net.ipv6.conf.all.forwarding".to_owned());
    }
    let mut on = Vec::new();
    let mut off = Vec::new();
    for interface in &flags.interfaces {
        let name = interface.device.interface();
        for (flag, key, follows) in [
            (
                interface.ipv4,
                format!("net.ipv4.conf.{name}.forwarding"),
                ipv4_tools.is_some(),
            ),
            (
                interface.ipv6_force,
                format!("net.ipv6.conf.{name}.force_forwarding"),
                false,
            ),
        ] {
            match flag {
                Flag::On if follows => {}
                Flag::On => on.push(key),
                Flag::Off | Flag::Missing => off.push(key),
            }
        }
    }
    if agent.forwards {
        forwarding_on_a_gateway(&switches, &off, agent, ipv4_tools.as_deref())
    } else {
        forwarding_off(&switches, &on, ipv4_tools.as_deref())
    }
}

/// [`forwarding`] on a node whose agent sets no flag: `switches` lists the host's own switches that are on,
/// `on` the flags of the agent's interfaces that are on, both without what `ipv4_tools`, the container or
/// VM tools whose bridges stand beside `net.ipv4.ip_forward` at 1, turned on; that is only noted.
fn forwarding_off(switches: &[String], on: &[String], ipv4_tools: Option<&str>) -> Finding {
    let note = ipv4_tools.map(|tools| {
        format!("net.ipv4.ip_forward is on for the whole host, which {tools} turns on and needs")
    });
    if switches.is_empty() && on.is_empty() {
        return match note {
            Some(note) => Finding::new(
                Check::Forwarding,
                Status::Info,
                format!("{note}; the agent sets no forwarding flag here"),
            ),
            None => Finding::new(
                Check::Forwarding,
                Status::Ok,
                "forwarding is off; the agent sets no forwarding flag here",
            ),
        };
    }
    let on: Vec<String> = switches.iter().chain(on).cloned().collect();
    let summary = std::iter::once(format!(
        "on although the agent sets no forwarding flag here: {}",
        on.join(", ")
    ))
    .chain(note)
    .collect::<Vec<_>>()
    .join("; ");
    Finding::new(Check::Forwarding, Status::Warn, summary).remedy(concat!(
        "find what sets them (the interim star, Docker, or a run of the agent while this node was a ",
        "gateway); table inet hopak still drops mesh and spoke traffic to the LAN"
    ))
}

/// [`forwarding`] on a gateway whose agent sets the flags of its interfaces: `switches` lists the host's
/// own switches that are on but `net.ipv4.ip_forward` where `ipv4_tools`, the container or VM tools whose
/// bridges stand beside it, turned it on, and `off` the agent's flags that are off.
fn forwarding_on_a_gateway(
    switches: &[String],
    off: &[String],
    agent: AgentForwarding,
    ipv4_tools: Option<&str>,
) -> Finding {
    if !off.is_empty() {
        let remedy = if agent.faults {
            concat!(
                "the agent cannot write them: its faults are listed under agent; a read-only /proc/sys, ",
                "as in a container, needs them set when it starts"
            )
        } else {
            concat!(
                "the agent sets them again at its next apply, within a minute, and keeps them off while ",
                "table inet hopak is not in force; if they keep going off, something resets them, such as ",
                "a write to net.ipv6.conf.all.forwarding or net.ipv4.ip_forward"
            )
        };
        return Finding::new(
            Check::Forwarding,
            Status::Fail,
            format!("off although this node forwards: {}", off.join(", ")),
        )
        .remedy(remedy);
    }
    let mut problems = Vec::new();
    let mut remedies = Vec::new();
    let mut notes = Vec::new();
    if let Some(tools) = ipv4_tools {
        // Docker and its kind turn the switch on and need it; the forward chain's final drop and ufw's
        // routed policy still decide what the host forwards.
        notes.push(format!(
            "net.ipv4.ip_forward is on for the whole host as well, which {tools} turns on and needs: leave \
             it on"
        ));
    }
    if !switches.is_empty() {
        problems.push(format!(
            "the host's own switches are on too: {}",
            switches.join(", ")
        ));
        remedies.push(concat!(
            "unless something else needs them (Docker), turn them off and remove what sets them, such as ",
            "the interim star's file in /etc/sysctl.d: the agent needs only the flags of its interfaces, ",
            "and with a switch on the host routes between all its interfaces; turning net.ipv4.ip_forward ",
            "off clears the agent's IPv4 flags as well, which it sets again at its next rebuild"
        ));
    }
    if agent.resets > 0 {
        problems.push(format!(
            "the agent found them reset {} time(s) since it started and set them again",
            agent.resets
        ));
        remedies.push(concat!(
            "find what writes net.ipv6.conf.all.forwarding or net.ipv4.ip_forward ",
            "(a firewall or container tool); spokes lose the mesh until the agent's next rebuild"
        ));
    }
    if problems.is_empty() {
        if notes.is_empty() {
            return Finding::new(
                Check::Forwarding,
                Status::Ok,
                "the flags this node forwards with are on",
            );
        }
        return Finding::new(
            Check::Forwarding,
            Status::Info,
            format!("the flags this node forwards with are on; {}", notes.join("; ")),
        );
    }
    let summary = std::iter::once(format!(
        "the flags this node forwards with are on, but {}",
        problems.join("; ")
    ))
    .chain(notes)
    .collect::<Vec<_>>()
    .join("; ");
    Finding::new(Check::Forwarding, Status::Warn, summary).remedy(remedies.join("; "))
}

/// The tools behind container and VM bridges, each with its bridges, such as `Docker (docker0, br-1f2e3d)`;
/// `None` for no bridge.
fn bridge_tools(bridges: &[String]) -> Option<String> {
    let mut tools: Vec<(&str, Vec<&str>)> = Vec::new();
    for bridge in bridges {
        let tool = bridge_tool(bridge);
        match tools.iter_mut().find(|(name, _)| *name == tool) {
            Some((_, names)) => names.push(bridge),
            None => tools.push((tool, vec![bridge.as_str()])),
        }
    }
    let texts: Vec<String> = tools
        .iter()
        .map(|(tool, names)| format!("{tool} ({})", names.join(", ")))
        .collect();
    (!texts.is_empty()).then(|| texts.join(" and "))
}

/// The tool that makes a bridge of this name.
fn bridge_tool(name: &str) -> &'static str {
    if name.starts_with("podman") || name.starts_with("cni-podman") {
        "Podman"
    } else if name.starts_with("docker") || name.starts_with("br-") {
        "Docker"
    } else if name.starts_with("virbr") {
        "libvirt"
    } else if name.starts_with("lxcbr") || name.starts_with("lxdbr") {
        "LXD"
    } else {
        "Kubernetes"
    }
}

/// What `ufw status` said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UfwStatus {
    /// There is no ufw.
    NotInstalled,
    /// ufw would not tell: it reads its rules as root only.
    Unreadable,
    /// ufw is installed and not active.
    Inactive,
    /// ufw is active with these rules.
    Active(Vec<UfwLine>),
}

impl UfwStatus {
    /// Reads the output of `ufw status`.
    ///
    /// ```text
    /// Status: active
    ///
    /// To                         Action      From
    /// --                         ------      ----
    /// Anywhere on hpk0           ALLOW       Anywhere
    /// 51820/udp (v6)             ALLOW       Anywhere (v6)
    /// ```
    ///
    /// Output without a `Status:` line reads as [`Self::Unreadable`].
    pub fn parse(text: &str) -> Self {
        let mut lines = text.lines();
        let status = lines
            .by_ref()
            .find_map(|line| line.trim().strip_prefix("Status:").map(str::trim));
        match status {
            Some("inactive") => Self::Inactive,
            Some("active") => Self::Active(lines.filter_map(UfwLine::parse).collect()),
            _ => Self::Unreadable,
        }
    }
}

/// One rule line of `ufw status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwLine {
    /// The `To` column without its `(v6)` mark.
    pub to: String,
    /// The `Action` column.
    pub action: String,
    /// The `From` column without its `(v6)` mark.
    pub from: String,
    /// Whether this is the IPv6 copy of a rule.
    pub v6: bool,
}

/// The actions of a ufw rule, as `ufw status` prints them.
const UFW_ACTIONS: [&str; 4] = ["ALLOW", "DENY", "REJECT", "LIMIT"];
/// The direction that may follow the action: `IN` or `OUT`, or `FWD` for a route rule.
const UFW_DIRECTIONS: [&str; 3] = ["IN", "OUT", "FWD"];
/// The logging marks ufw writes after the `From` column.
const UFW_LOG_MARKS: [&str; 2] = ["(log)", "(log-all)"];

impl UfwLine {
    /// Whether the line is for IPv6: it carries ufw's `(v6)` mark, which ufw prints only where both ends
    /// are any IPv6 address or the rule names ports alone, or its source is an IPv6 address, as in
    /// `51821/udp ALLOW 2001:db8:1::/64`.
    fn is_ipv6(&self) -> bool {
        self.v6 || self.from.contains(':')
    }

    /// Reads one rule line. ufw writes it as `%-26s %-12s%-26s`: the `To` column padded to 26 characters, a
    /// space, the action padded to 12, then the `From` column, a logging mark and a comment. A `To` of 26
    /// characters or more, such as `Anywhere (v6) on wlp0s20f3`, leaves a single space before the action, so
    /// the columns are found by the action word rather than by the spaces between them: the first `ALLOW`,
    /// `DENY`, `REJECT` or `LIMIT` after the first word, with the `IN`, `OUT` or `FWD` after it. An interface
    /// named like an action word, in the `To` column before the action, would be taken for it. Every other
    /// line, such as the header and what `ufw status verbose` adds, reads as `None`.
    fn parse(line: &str) -> Option<Self> {
        let line = line
            .split_once(" # ")
            .map(|(rule, _comment)| rule)
            .unwrap_or(line);
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        let (at, action) = words
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, word)| UFW_ACTIONS.contains(word))?;
        let (to, rest) = words.split_at_checked(at)?;
        let rest = rest.get(1..)?;
        let (action, from) = match rest.split_first() {
            Some((direction, from)) if UFW_DIRECTIONS.contains(direction) => {
                (format!("{action} {direction}"), from)
            }
            _ => ((*action).to_owned(), rest),
        };
        let from = match from.split_last() {
            Some((mark, from)) if UFW_LOG_MARKS.contains(mark) => from,
            _ => from,
        };
        if from.is_empty() {
            return None;
        }
        let (to, from) = (to.join(" "), from.join(" "));
        let v6 = to.contains("(v6)") || from.contains("(v6)");
        let strip = |column: &str| column.replace(" (v6)", "");
        Some(Self {
            to: strip(&to),
            action,
            from: strip(&from),
            v6,
        })
    }
}

/// A ufw rule that a node's roles need (DESIGN.md section 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UfwRule {
    /// `ufw allow in on <if>`: what arrives on a WireGuard interface goes to table `inet hopak`, whose
    /// drops are final.
    AllowInOn(DeviceId),
    /// `ufw allow <port>/udp`: a WireGuard port reachable from outside.
    AllowUdp(u16),
    /// `ufw route allow in on <from> out on <to>`: forwarding between the devices, from M2.
    RouteAllow {
        /// The interface packets arrive on.
        from: DeviceId,
        /// The interface they leave on.
        to: DeviceId,
    },
    /// `ufw route allow in on <from> out on <out>`: an internet exit's packets from the devices of
    /// `hpk-gw0` to an uplink (DESIGN.md sections 9.2 and 11.1, row 138). A broader route rule covers it:
    /// one out on the uplink from anywhere, one in on `<from>` to anywhere, or one from anywhere to
    /// anywhere. Its IPv4 line suffices, since table `inet hopak` rejects the exit's IPv6 before ufw sees
    /// it.
    RouteAllowOut {
        /// The interface packets arrive on.
        from: DeviceId,
        /// The uplink they leave on.
        out: IfName,
    },
}

impl UfwRule {
    /// The command that adds the rule, as arguments.
    pub fn argv(self) -> Vec<String> {
        let words: Vec<String> = match self {
            Self::AllowInOn(device) => vec![
                "allow".into(),
                "in".into(),
                "on".into(),
                device.interface().into(),
            ],
            Self::AllowUdp(port) => vec!["allow".into(), format!("{port}/udp")],
            Self::RouteAllow { from, to } => vec![
                "route".into(),
                "allow".into(),
                "in".into(),
                "on".into(),
                from.interface().into(),
                "out".into(),
                "on".into(),
                to.interface().into(),
            ],
            Self::RouteAllowOut { from, out } => vec![
                "route".into(),
                "allow".into(),
                "in".into(),
                "on".into(),
                from.interface().into(),
                "out".into(),
                "on".into(),
                out.as_str().into(),
            ],
        };
        std::iter::once("ufw".to_owned()).chain(words).collect()
    }

    /// Whether a line of `ufw status` is this rule, for one address family.
    fn is(self, line: &UfwLine) -> bool {
        let allow = matches!(line.action.as_str(), "ALLOW" | "ALLOW IN");
        match self {
            Self::AllowInOn(device) => {
                allow && line.to == format!("Anywhere on {}", device.interface()) && line.from == "Anywhere"
            }
            Self::AllowUdp(port) => {
                allow
                    && (line.to == format!("{port}/udp") || line.to == port.to_string())
                    && line.from == "Anywhere"
            }
            Self::RouteAllow { from, to } => {
                line.action == "ALLOW FWD"
                    && line.to == format!("Anywhere on {}", to.interface())
                    && line.from == format!("Anywhere on {}", from.interface())
            }
            Self::RouteAllowOut { from, out } => {
                line.action == "ALLOW FWD"
                    && (line.to == "Anywhere" || line.to == format!("Anywhere on {out}"))
                    && (line.from == "Anywhere" || line.from == format!("Anywhere on {}", from.interface()))
            }
        }
    }

    /// For a UDP port, the sources other than anywhere that ufw lets reach it over one family, such as the
    /// LAN, in the order of the status and without repeats; none for the other rules. A line limited to an
    /// incoming interface, which ufw prints as `51821/udp on enp3s0`, counts as such a source, as what
    /// arrives on that interface.
    fn sources(self, lines: &[UfwLine], v6: bool) -> Vec<String> {
        let Self::AllowUdp(port) = self else {
            return Vec::new();
        };
        let mut sources: Vec<String> = Vec::new();
        for line in lines.iter().filter(|line| line.is_ipv6() == v6) {
            let allow = matches!(line.action.as_str(), "ALLOW" | "ALLOW IN");
            let source = match (allow, port_column(&line.to, port)) {
                (true, Some(PortColumn::Any)) if line.from != "Anywhere" => line.from.clone(),
                (true, Some(PortColumn::On(interface))) if line.from == "Anywhere" => {
                    format!("what arrives on {interface}")
                }
                (true, Some(PortColumn::On(interface))) => format!("{} on {interface}", line.from),
                (true, Some(PortColumn::Any) | None) | (false, _) => continue,
            };
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        sources
    }

    /// How far ufw lets IPv4, then IPv6, reach a UDP port: `None` for the other rules, and no IPv6 where ufw
    /// keeps no IPv6 rules.
    fn reach(self, lines: &[UfwLine]) -> Option<(Reach, Option<Reach>)> {
        let Self::AllowUdp(_) = self else {
            return None;
        };
        let family = |v6: bool| {
            if lines.iter().any(|line| line.is_ipv6() == v6 && self.is(line)) {
                Reach::Anywhere
            } else {
                let sources = self.sources(lines, v6);
                if sources.is_empty() {
                    Reach::Nowhere
                } else {
                    Reach::Only(sources)
                }
            }
        };
        Some((family(false), ipv6_kept(lines).then(|| family(true))))
    }

    /// Whether ufw opens a UDP port to some sources only in one family at least: its owner narrowed it,
    /// and `setup` does not widen it.
    fn is_narrowed(self, lines: &[UfwLine]) -> bool {
        self.reach(lines).is_some_and(|(ipv4, ipv6)| {
            matches!(ipv4, Reach::Only(_)) || matches!(ipv6, Some(Reach::Only(_)))
        })
    }

    /// Whether the rules hold this one: its IPv4 line, and its IPv6 line too where ufw keeps IPv6 rules and
    /// the rule carries IPv6.
    fn is_in(self, lines: &[UfwLine]) -> bool {
        let v6_kept = self.carries_ipv6() && ipv6_kept(lines);
        let has = |v6: bool| lines.iter().any(|line| line.is_ipv6() == v6 && self.is(line));
        has(false) && (!v6_kept || has(true))
    }

    /// Whether the rule lets IPv6 through that ufw would otherwise judge: not the exit's route rule.
    const fn carries_ipv6(self) -> bool {
        match self {
            Self::AllowInOn(_) | Self::AllowUdp(_) | Self::RouteAllow { .. } => true,
            Self::RouteAllowOut { .. } => false,
        }
    }

    /// The uplink the rule names, whose name a shell may need quoted.
    pub(crate) const fn uplink(self) -> Option<IfName> {
        match self {
            Self::AllowInOn(_) | Self::AllowUdp(_) | Self::RouteAllow { .. } => None,
            Self::RouteAllowOut { out, .. } => Some(out),
        }
    }
}

impl fmt::Display for UfwRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.argv().join(" "))
    }
}

/// How far ufw lets one address family reach a UDP port.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    /// From anywhere, as the node needs it.
    Anywhere,
    /// From these sources alone, such as the LAN or what arrives on one interface.
    Only(Vec<String>),
    /// From nowhere: no line allows the port.
    Nowhere,
}

impl Reach {
    /// How wide it is, to put the wider of two families first.
    const fn width(&self) -> u8 {
        match self {
            Self::Anywhere => 2,
            Self::Only(_) => 1,
            Self::Nowhere => 0,
        }
    }

    /// The words for it over `family`, such as `only to 192.0.2.0/24 over IPv4`.
    fn words(&self, family: &str) -> String {
        match self {
            Self::Anywhere => format!("to anywhere over {family}"),
            Self::Only(sources) => format!("only to {} over {family}", sources.join(" and ")),
            Self::Nowhere => format!("not at all over {family}"),
        }
    }
}

/// What ufw lets reach UDP `port`, family by family where they differ, for a port its owner narrowed: such
/// as `UDP 51821 is open only to 192.0.2.0/24 and 2001:db8:1::/64, so nothing elsewhere reaches it`.
fn reach_words(port: u16, ipv4: &Reach, ipv6: Option<&Reach>) -> String {
    let only = |all: Vec<&String>| {
        let mut sources: Vec<&str> = Vec::with_capacity(all.len());
        for source in all {
            if !sources.contains(&source.as_str()) {
                sources.push(source);
            }
        }
        format!(
            "UDP {port} is open only to {}, so nothing elsewhere reaches it",
            sources.join(" and ")
        )
    };
    match (ipv4, ipv6) {
        (Reach::Only(v4), None) => only(v4.iter().collect()),
        (Reach::Only(v4), Some(Reach::Only(v6))) => only(v4.iter().chain(v6).collect()),
        (_, Some(ipv6)) => {
            let ((wide, wide_family), (narrow, narrow_family)) = if ipv4.width() >= ipv6.width() {
                ((ipv4, "IPv4"), (ipv6, "IPv6"))
            } else {
                ((ipv6, "IPv6"), (ipv4, "IPv4"))
            };
            let over = if *wide == Reach::Anywhere {
                format!(" over {narrow_family}")
            } else {
                String::new()
            };
            format!(
                "UDP {port} is open {} but {}, so nothing elsewhere reaches it{over}",
                wide.words(wide_family),
                narrow.words(narrow_family)
            )
        }
        (ipv4, None) => format!("UDP {port} is open {}", ipv4.words("IPv4")),
    }
}

/// Whether ufw keeps IPv6 rules: one line at least is IPv6.
fn ipv6_kept(lines: &[UfwLine]) -> bool {
    lines.iter().any(UfwLine::is_ipv6)
}

/// The `To` column of a rule for a UDP port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortColumn<'a> {
    /// `<port>/udp` or `<port>`: on any interface.
    Any,
    /// The same limited to an incoming interface, which ufw prints as `<port>/udp on <if>`.
    On(&'a str),
}

/// What the `To` column `to` says of UDP `port`; `None` for a column of anything else.
fn port_column(to: &str, port: u16) -> Option<PortColumn<'_>> {
    let (column, interface) = match to.split_once(" on ") {
        Some((column, interface)) => (column, PortColumn::On(interface)),
        None => (to, PortColumn::Any),
    };
    let udp = column.strip_suffix("/udp").unwrap_or(column);
    (udp == port.to_string()).then_some(interface)
}

/// What decides the ufw rules a node needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfwNeeds {
    /// The node's roles.
    pub roles: Roles,
    /// The UDP port of the mesh device, if the node should accept direct paths from outside: a node in a
    /// mesh, which members and a newcomer's join reach at its endpoints (decision-log row 139).
    pub inbound_wg_port: Option<u16>,
    /// The UDP port of the spoke device, which a gateway's spokes connect to.
    pub gateway_port: u16,
    /// Whether the agent forwards for the gateway role, between `hpk-gw0` and `hpk0`: from milestone M2,
    /// on a kernel with `force_forwarding`.
    pub forwarding: bool,
    /// Whether the agent forwards for the relay role, on `hpk0`: from milestone M3.
    pub relay_forwarding: bool,
}

/// The ufw rules a node's roles need, the table of DESIGN.md section 11.1, in its order.
pub fn ufw_rules(needs: UfwNeeds) -> Vec<UfwRule> {
    let gateway = needs.roles.contains(Roles::GATEWAY);
    let relay = needs.roles.contains(Roles::RELAY);
    let mut rules = vec![UfwRule::AllowInOn(DeviceId::Mesh)];
    rules.extend(needs.inbound_wg_port.map(UfwRule::AllowUdp));
    if gateway {
        rules.push(UfwRule::AllowUdp(needs.gateway_port));
        rules.push(UfwRule::AllowInOn(DeviceId::Gateway));
    }
    if gateway && needs.forwarding {
        rules.push(UfwRule::RouteAllow {
            from: DeviceId::Gateway,
            to: DeviceId::Mesh,
        });
        rules.push(UfwRule::RouteAllow {
            from: DeviceId::Mesh,
            to: DeviceId::Gateway,
        });
    }
    if relay && needs.relay_forwarding {
        rules.push(UfwRule::RouteAllow {
            from: DeviceId::Mesh,
            to: DeviceId::Mesh,
        });
    }
    rules
}

/// The rules of `needed` that the status lacks, in the order of `needed`: every one when the status cannot
/// be read, none when ufw is absent or inactive. A UDP port that ufw opens to some sources only, such as the
/// LAN, is not lacking: its owner narrowed it ([`narrowed_ufw_rules`]), and `setup` does not widen it.
pub fn missing_ufw_rules(status: &UfwStatus, needed: &[UfwRule]) -> Vec<UfwRule> {
    match status {
        UfwStatus::NotInstalled | UfwStatus::Inactive => Vec::new(),
        UfwStatus::Unreadable => needed.to_vec(),
        UfwStatus::Active(lines) => needed
            .iter()
            .copied()
            .filter(|rule| !rule.is_in(lines) && !rule.is_narrowed(lines))
            .collect(),
    }
}

/// The UDP ports of `needed` that ufw opens to some sources only in one address family at least, such as
/// the LAN or what arrives on one interface, each with the words that say how far it opens them, family by
/// family where they differ: nothing from elsewhere reaches them, such as a member away from home.
pub fn narrowed_ufw_rules(status: &UfwStatus, needed: &[UfwRule]) -> Vec<(UfwRule, String)> {
    let UfwStatus::Active(lines) = status else {
        return Vec::new();
    };
    needed
        .iter()
        .copied()
        .filter(|rule| !rule.is_in(lines) && rule.is_narrowed(lines))
        .filter_map(|rule| {
            let UfwRule::AllowUdp(port) = rule else {
                return None;
            };
            let (ipv4, ipv6) = rule.reach(lines)?;
            Some((rule, reach_words(port, &ipv4, ipv6.as_ref())))
        })
        .collect()
}

/// The ufw rules against what the node's roles need. ufw's drops are final like ours, so a missing
/// `allow in on hpk0` blocks what table `inet hopak` accepts (DESIGN.md section 8.3).
pub fn ufw(status: &UfwStatus, needed: &[UfwRule]) -> Finding {
    match status {
        UfwStatus::NotInstalled => Finding::new(Check::Ufw, Status::Info, "ufw is not installed"),
        UfwStatus::Inactive => Finding::new(Check::Ufw, Status::Info, "ufw is inactive"),
        UfwStatus::Unreadable => Finding::new(Check::Ufw, Status::Unknown, "cannot read the ufw rules")
            .remedy("ufw shows its rules to root only: run as root"),
        UfwStatus::Active(_) => {
            let missing = missing_ufw_rules(status, needed);
            let narrowed = narrowed_ufw_rules(status, needed);
            let limits: Vec<String> = narrowed.iter().map(|(_, words)| words.clone()).collect();
            if missing.is_empty() && limits.is_empty() {
                return Finding::new(Check::Ufw, Status::Ok, "ufw has the rules this node's roles need");
            }
            if missing.is_empty() {
                let open: Vec<String> = narrowed.iter().map(|(rule, _)| rule.to_string()).collect();
                return Finding::new(Check::Ufw, Status::Info, limits.join("; ")).remedy(format!(
                    "if a member or device should connect from elsewhere: sudo {}, and forward the port to \
                     this host on your router",
                    open.join(" and sudo ")
                ));
            }
            let summary = std::iter::once(format!(
                "missing: {}",
                missing
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ))
            .chain(limits)
            .collect::<Vec<_>>()
            .join("; ");
            Finding::new(Check::Ufw, Status::Fail, summary).remedy("sudo hopak setup --ufw")
        }
    }
}

/// Whether table `inet hopak` is in the ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NftTable {
    /// It is.
    Present,
    /// It is not.
    Absent,
    /// The ruleset could not be read: listing it needs `CAP_NET_ADMIN`.
    Unreadable,
    /// There is no `nft` program.
    NotInstalled,
}

/// Table `inet hopak`: the authoritative destination filter (DESIGN.md section 8.3).
pub fn nft_table(table: NftTable) -> Finding {
    match table {
        NftTable::Present => Finding::new(Check::NftTable, Status::Ok, "table inet hopak is in force"),
        NftTable::Absent => Finding::new(Check::NftTable, Status::Fail, "table inet hopak is missing")
            .remedy("the agent applies it with its first netmap; restart hopakd if it is running"),
        NftTable::Unreadable => Finding::new(
            Check::NftTable,
            Status::Unknown,
            "cannot read the nftables ruleset",
        )
        .remedy("listing it needs root"),
        NftTable::NotInstalled => Finding::new(Check::NftTable, Status::Fail, "nft is not installed")
            .remedy("install nftables, which the package depends on"),
    }
}

/// IPv6 on the mesh interface: agents talk over their app IPv6 addresses, so the agent needs IPv6 on
/// `hpk0` whatever the host's default is (DESIGN.md section 7.1). `disable_ipv6` is the flag read.
pub fn ipv6(disable_ipv6: Flag) -> Finding {
    let name = DeviceId::Mesh.interface();
    match disable_ipv6 {
        Flag::Off => Finding::new(Check::Ipv6, Status::Ok, format!("IPv6 is enabled on {name}")),
        Flag::On => Finding::new(Check::Ipv6, Status::Fail, format!("IPv6 is disabled on {name}"))
            .remedy(format!("sysctl -w net.ipv6.conf.{name}.disable_ipv6=0")),
        Flag::Missing => Finding::new(
            Check::Ipv6,
            Status::Fail,
            format!("no IPv6 on {name}: the interface is missing or the kernel runs without IPv6"),
        ),
    }
}

/// The host's LAN addresses against the one recorded, to which the router forwards the WireGuard ports
/// (DESIGN.md section 1.5): a host that lost it needs a DHCP reservation. With none recorded, which is all
/// the doctor has for now, they are listed with that tip.
pub fn lan_address(recorded: Option<IpAddr>, current: &[IpAddr]) -> Finding {
    let list = || {
        let texts: Vec<String> = current.iter().map(ToString::to_string).collect();
        if texts.is_empty() {
            "none".to_owned()
        } else {
            texts.join(", ")
        }
    };
    match recorded {
        None if current.is_empty() => {
            Finding::new(Check::LanAddress, Status::Info, "this host has no LAN address")
        }
        None => Finding::new(
            Check::LanAddress,
            Status::Info,
            format!("this host is at {} on the LAN", list()),
        )
        .remedy(
            "if your router forwards the WireGuard ports here, reserve this address for the host in the \
             router's DHCP settings, so that it stays",
        ),
        Some(addr) if current.contains(&addr) => Finding::new(
            Check::LanAddress,
            Status::Ok,
            format!("the host still has {addr}"),
        ),
        Some(addr) => Finding::new(
            Check::LanAddress,
            Status::Warn,
            format!(
                "the router forwards to {addr}, which this host no longer has (it has {})",
                list()
            ),
        )
        .remedy("give the host a DHCP reservation, or move the router's forward"),
    }
}

/// The ufw rules an internet exit needs (DESIGN.md sections 9.2 and 11.1, row 138): a route rule from
/// `hpk-gw0` to each uplink, unless ufw's routed policy is `ACCEPT`. With the policy unknown they are asked
/// for, as under ufw's default `DROP`; a route rule that ufw does not need harms nothing.
pub fn exit_ufw_rules(uplinks: &[IfName], policy: Option<UfwForwardPolicy>) -> Vec<UfwRule> {
    if policy == Some(UfwForwardPolicy::Accept) {
        return Vec::new();
    }
    uplinks
        .iter()
        .map(|&out| UfwRule::RouteAllowOut {
            from: DeviceId::Gateway,
            out,
        })
        .collect()
}

/// The chain Docker leaves to the host's own rules; it is jumped to first from `FORWARD`.
const DOCKER_USER: &str = "DOCKER-USER";
/// How ufw's chains begin, `ufw-before-forward` and the like, in tables `ip filter` and `ip6 filter` under
/// `iptables-nft`.
const UFW_CHAIN_PREFIXES: [&str; 2] = ["ufw-", "ufw6-"];

/// The ruleset's base chains on the forward hook, as `nft -j list chains` lists them (DESIGN.md section 9.2,
/// row 138). A drop is final in any base chain, so a chain of another table whose policy is drop judges
/// the exit's packets as well as ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardChains {
    /// The chains, in the order `nft` lists them.
    Listed(Vec<ForwardChain>),
    /// The ruleset could not be read: listing it needs `CAP_NET_ADMIN`.
    Unreadable,
    /// There is no `nft` program.
    NotInstalled,
    /// `nft` printed something other than its JSON list of chains.
    Unparsable,
}

impl ForwardChains {
    /// Reads the output of `nft -j list chains`:
    ///
    /// ```text
    /// {"nftables": [{"metainfo": {"version": "1.1.7", …}},
    ///   {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER", "handle": 1}},
    ///   {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "handle": 3, "type": "filter",
    ///    "hook": "forward", "prio": 0, "policy": "drop"}}]}
    /// ```
    ///
    /// Output that is not JSON or has no `nftables` list, and a chain without a family, a table or a name,
    /// read as [`Self::Unparsable`].
    pub fn parse(json: &str) -> Self {
        Self::chains(json).map(Self::Listed).unwrap_or(Self::Unparsable)
    }

    fn chains(json: &str) -> Option<Vec<ForwardChain>> {
        let value: Value = serde_json::from_str(json).ok()?;
        let mut docker = BTreeSet::new();
        let mut ufw = BTreeSet::new();
        let mut forward = Vec::new();
        for item in value.get("nftables")?.as_array()? {
            let Some(chain) = item.get("chain") else {
                continue;
            };
            let text = |key: &str| chain.get(key).and_then(Value::as_str);
            let (family, table, name) = (text("family")?, text("table")?, text("name")?);
            if name == DOCKER_USER {
                docker.insert((family, table));
            }
            if UFW_CHAIN_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
                ufw.insert((family, table));
            }
            if text("hook") == Some("forward") {
                forward.push((family, table, name, text("policy") == Some("drop")));
            }
        }
        Some(
            forward
                .into_iter()
                .map(|(family, table, name, drops)| ForwardChain {
                    family: family.to_owned(),
                    table: table.to_owned(),
                    name: name.to_owned(),
                    drops,
                    docker: docker.contains(&(family, table)),
                    ufw: ufw.contains(&(family, table)),
                })
                .collect(),
        )
    }
}

/// A base chain on the forward hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardChain {
    /// The family of its table: `ip`, `ip6`, `inet` or `bridge`.
    pub family: String,
    /// Its table.
    pub table: String,
    /// Its name.
    pub name: String,
    /// Whether its policy is drop: it drops what none of its rules accepts.
    pub drops: bool,
    /// Whether its table holds Docker's `DOCKER-USER` chain, where Docker leaves room for the host's rules.
    pub docker: bool,
    /// Whether its table holds ufw's chains, as under `iptables-nft`: ufw's routed policy and route rules
    /// decide there.
    pub ufw: bool,
}

impl ForwardChain {
    /// Whether the chain sees the exit's packets, which are IPv4: those of tables `ip` and `inet`.
    fn sees_ipv4(&self) -> bool {
        matches!(self.family.as_str(), "ip" | "inet")
    }

    /// Whether the chain is in one of hopak's tables, `inet hopak` or `inet hopak-exit`.
    fn is_ours(&self) -> bool {
        [TABLE, EXIT_TABLE]
            .iter()
            .any(|ours| ours.split_once(' ') == Some((self.family.as_str(), self.table.as_str())))
    }
}

impl fmt::Display for ForwardChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.family, self.table, self.name)
    }
}

/// What the agent's status says about the internet exit of its gateway (DESIGN.md section 9.2, row 138).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentExit {
    /// How many exit devices the gateway forwards for: its netmap's exit spokes. With none, [`exit`]
    /// checks nothing.
    pub spokes: usize,
    /// The uplinks: the interfaces of the main table's IPv4 default route with the lowest metric. Empty
    /// when there is no such route; `None` when the status does not say, as from an agent that has not read
    /// the routes or predates the exit.
    pub uplinks: Option<Vec<IfName>>,
    /// The uplink flags the agent turned on and owns.
    pub owned: Vec<IfName>,
    /// The uplink flags the agent found on and uses without owning them.
    pub found_on: Vec<IfName>,
    /// Whether the agent reports a fault of its uplink flags, its ownership record or table
    /// `inet hopak-exit`: its status lists each.
    pub faults: bool,
    /// How often since it started the agent found an uplink flag it owns reset behind it.
    pub resets: u64,
}

/// What `doctor` reads on the host for an internet exit (DESIGN.md section 9.2, row 138).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitHost {
    /// The IPv4 forwarding flag of each uplink, `net.ipv4.conf.<uplink>.forwarding`. An uplink not in the
    /// map counts as missing.
    pub flags: BTreeMap<IfName, Flag>,
    /// Table `inet hopak-exit`.
    pub table: NftTable,
    /// ufw's routed policy, `DEFAULT_FORWARD_POLICY` in `/etc/default/ufw`; `None` if it could not be read.
    pub forward_policy: Option<UfwForwardPolicy>,
    /// The ruleset's base chains on the forward hook.
    pub chains: ForwardChains,
}

/// A gateway's internet exit against what it needs (DESIGN.md section 9.2, row 138). Nothing for a node
/// without exit spokes. Otherwise, in this order:
///
/// - **The uplink and its flag.** Unknown when the status names no uplink. A warning without an IPv4
///   default route: the exit has no uplink. A failure while an uplink's flag is off or missing, with a
///   remedy that depends on whether the agent reports faults; a warning when the agent found a flag it owns
///   reset since it started. Green otherwise, saying which flags the agent found on and leaves on.
/// - **Table `inet hopak-exit`**, only while the agent owns a flag or the table stands: a failure if it is
///   missing while the agent owns a flag, since LAN hosts can then route through the uplink; a warning if
///   it stands while the agent owns none, since it then drops what the host forwarded through a flag found
///   on.
///
/// With at least one uplink, two more:
///
/// - **ufw.** Under `ACCEPT`, inactive or absent, ufw drops none of the exit's packets and the exit needs no
///   rule, with or without one: while the agent owns a flag that is a warning, worded for what holds (ufw
///   filters nothing that enters on the uplink, and table `inet hopak-exit` alone drops what of it does not
///   go to the exit devices), and otherwise information. Under `DROP` or `REJECT` the route rule from
///   `hpk-gw0` to each uplink, or a broader one, is green, and without it the finding fails and prints the
///   missing rules, which `sudo hopak setup --ufw` offers. A policy that cannot be read is unknown without
///   the rule, and prints it too.
/// - **Other forward chains.** The base chains on the forward hook of tables `ip` and `inet` other than
///   hopak's whose policy is drop, which judge the exit's IPv4 too, are a warning: their rules are not
///   read, so one may let the exit through already. A chain of ufw's own table is left to the ufw finding
///   while ufw is active and a route rule covers the exit or ufw's routed policy asks for one; under
///   `ACCEPT` it is listed, since its drop policy then comes from Docker, which shares the table. For
///   Docker's chains the remedy is its two `DOCKER-USER` rules per uplink, for ufw's the route rule, and for
///   others an accept of what enters on `hpk-gw0` and leaves on the uplink, and of its replies.
///
/// A printed command whose interface name is not a plain word, of ASCII letters, digits, `_`, `.` and `-`,
/// carries a note to quote the name for the shell.
pub fn exit(agent: &AgentExit, host: &ExitHost, ufw: &UfwStatus) -> Vec<Finding> {
    if agent.spokes == 0 {
        return Vec::new();
    }
    let mut findings = vec![exit_uplinks(agent, &host.flags)];
    findings.extend(exit_table(agent, host.table));
    if let Some(uplinks) = agent.uplinks.as_deref().filter(|uplinks| !uplinks.is_empty()) {
        findings.push(exit_ufw(agent, uplinks, ufw, host.forward_policy));
        findings.push(exit_chains(uplinks, host, ufw));
    }
    findings
}

/// The names, joined for a summary.
fn names(uplinks: &[IfName]) -> String {
    let names: Vec<&str> = uplinks.iter().map(IfName::as_str).collect();
    names.join(", ")
}

/// A command to paste into a shell, with a note when an interface's name in it needs quoting there.
fn pasteable(command: &str, uplink: IfName) -> String {
    if is_plain_word(uplink.as_str()) {
        command.to_owned()
    } else {
        format!("{command} (quote {uplink} for the shell)")
    }
}

/// [`exit`]'s finding on the uplinks and their flags.
fn exit_uplinks(agent: &AgentExit, flags: &BTreeMap<IfName, Flag>) -> Finding {
    let devices = agent.spokes;
    let Some(uplinks) = &agent.uplinks else {
        return Finding::new(
            Check::Exit,
            Status::Unknown,
            format!("the agent's status names no uplink for {devices} exit device(s)"),
        )
        .remedy("a hopakd from before the internet exit, or one that has not read the routes yet");
    };
    if uplinks.is_empty() {
        return Finding::new(
            Check::Exit,
            Status::Warn,
            format!(
                "the exit has no uplink: this host has no IPv4 default route, so {devices} exit device(s) \
                 reach only the mesh"
            ),
        )
        .remedy("the agent follows a new default route within a minute");
    }
    let off: Vec<String> = uplinks
        .iter()
        .filter_map(
            |uplink| match flags.get(uplink).copied().unwrap_or(Flag::Missing) {
                Flag::On => None,
                Flag::Off => Some(uplink.forwarding_key()),
                Flag::Missing => Some(format!("{} (missing)", uplink.forwarding_key())),
            },
        )
        .collect();
    if !off.is_empty() {
        let remedy = if agent.faults {
            "the agent cannot set it: its faults are listed under agent"
        } else {
            concat!(
                "the agent sets it at its next apply, within a minute, while table inet hopak is in force; ",
                "if it keeps going off, something resets it, such as a write to net.ipv4.ip_forward"
            )
        };
        return Finding::new(
            Check::Exit,
            Status::Fail,
            format!(
                "off although {devices} exit device(s) go out through it: {}",
                off.join(", ")
            ),
        )
        .remedy(remedy);
    }
    let through = names(uplinks);
    if agent.resets > 0 {
        return Finding::new(
            Check::Exit,
            Status::Warn,
            format!(
                "the exit goes out through {through}, but the agent found the flag it owns reset {} time(s) \
                 since it started and set it again",
                agent.resets
            ),
        )
        .remedy(concat!(
            "find what writes the uplink's flag or net.ipv4.ip_forward; ",
            "the exit devices lose the internet until the agent's next apply"
        ));
    }
    let found: Vec<IfName> = uplinks
        .iter()
        .copied()
        .filter(|uplink| agent.found_on.contains(uplink))
        .collect();
    let left_on = if found.is_empty() {
        String::new()
    } else {
        format!(
            "; the agent found {} on and leaves it on when the exit ends",
            names(&found)
        )
    };
    Finding::new(
        Check::Exit,
        Status::Ok,
        format!("{devices} exit device(s) go out through {through}, whose forwarding flag is on{left_on}"),
    )
}

/// [`exit`]'s finding on table `inet hopak-exit`: `None` while the agent owns no flag and the table does
/// not stand.
fn exit_table(agent: &AgentExit, table: NftTable) -> Option<Finding> {
    if agent.owned.is_empty() {
        return (table == NftTable::Present).then(|| {
            Finding::new(
                Check::Exit,
                Status::Warn,
                format!(
                    "table {EXIT_TABLE} stands although the agent owns no uplink flag: it drops what the \
                     host forwards from an uplink to another interface"
                ),
            )
            .remedy(format!(
                "the agent deletes it at its next apply; nft delete table {EXIT_TABLE} does it at once"
            ))
        });
    }
    let owned = names(&agent.owned);
    Some(match table {
        NftTable::Present => Finding::new(
            Check::Exit,
            Status::Ok,
            format!("table {EXIT_TABLE} is in force for {owned}"),
        ),
        NftTable::Absent => Finding::new(
            Check::Exit,
            Status::Fail,
            format!(
                "table {EXIT_TABLE} is missing while the agent owns the forwarding flag of {owned}, so LAN \
                 hosts can route through it"
            ),
        )
        .remedy(concat!(
            "the agent loads it again at its next apply, within a minute, ",
            "and turns the flag off while it cannot"
        )),
        NftTable::Unreadable => Finding::new(
            Check::Exit,
            Status::Unknown,
            format!("cannot read whether table {EXIT_TABLE} is in force"),
        )
        .remedy("listing it needs root"),
        NftTable::NotInstalled => Finding::new(Check::Exit, Status::Fail, "nft is not installed")
            .remedy("install nftables, which the package depends on"),
    })
}

/// [`exit`]'s finding on ufw, for uplinks that are known and not empty.
fn exit_ufw(
    agent: &AgentExit,
    uplinks: &[IfName],
    ufw: &UfwStatus,
    policy: Option<UfwForwardPolicy>,
) -> Finding {
    let lines = match ufw {
        UfwStatus::Unreadable => {
            return Finding::new(Check::Exit, Status::Unknown, "cannot read the ufw rules")
                .remedy("ufw shows its rules to root only: run as root");
        }
        UfwStatus::NotInstalled => return unfiltered_by_ufw(UfwPassesAll::NotInstalled, agent, uplinks),
        UfwStatus::Inactive => return unfiltered_by_ufw(UfwPassesAll::Inactive, agent, uplinks),
        UfwStatus::Active(lines) => lines,
    };
    let policy = match policy {
        Some(UfwForwardPolicy::Accept) => return unfiltered_by_ufw(UfwPassesAll::Accept, agent, uplinks),
        Some(UfwForwardPolicy::Drop) => Some("DROP"),
        Some(UfwForwardPolicy::Reject) => Some("REJECT"),
        None => None,
    };
    let missing: Vec<UfwRule> = exit_ufw_rules(uplinks, None)
        .into_iter()
        .filter(|rule| !rule.is_in(lines))
        .collect();
    if missing.is_empty() {
        return Finding::new(
            Check::Exit,
            Status::Ok,
            format!("ufw routes the exit from hpk-gw0 to {}", names(uplinks)),
        );
    }
    let commands: Vec<String> = missing
        .iter()
        .map(|rule| match rule.uplink() {
            Some(uplink) => pasteable(&rule.to_string(), uplink),
            None => rule.to_string(),
        })
        .collect();
    let commands = commands.join("; ");
    let remedy = if missing.iter().all(|&rule| offered(rule)) {
        "sudo hopak setup --ufw"
    } else {
        "sudo hopak setup --ufw, which leaves a rule for a name that needs quoting to be added by hand"
    };
    let Some(policy) = policy else {
        return Finding::new(
            Check::Exit,
            Status::Unknown,
            format!(
                "cannot read ufw's routed policy, DEFAULT_FORWARD_POLICY in /etc/default/ufw, and no route \
                 rule lets the exit out: missing: {commands}"
            ),
        )
        .remedy(format!(
            "if the policy is DROP or REJECT, as by ufw's default: {remedy}"
        ));
    };
    Finding::new(
        Check::Exit,
        Status::Fail,
        format!("ufw's routed policy is {policy} and no route rule lets the exit out: missing: {commands}"),
    )
    .remedy(remedy)
}

/// Why ufw drops none of the exit's packets, and none of anything else the host routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UfwPassesAll {
    /// There is no ufw.
    NotInstalled,
    /// ufw is installed and not active.
    Inactive,
    /// ufw is active and routes by `ACCEPT`.
    Accept,
}

/// [`exit_ufw`]'s finding when ufw drops none of the exit's packets, so the exit needs no rule. While the
/// agent owns an uplink's flag it is a warning, since what enters on that uplink then has table `inet
/// hopak-exit` alone between it and the host's other interfaces; the remedy says how ufw would filter it
/// as well, and what that costs.
fn unfiltered_by_ufw(why: UfwPassesAll, agent: &AgentExit, uplinks: &[IfName]) -> Finding {
    let what = match why {
        UfwPassesAll::NotInstalled => "ufw is not installed",
        UfwPassesAll::Inactive => "ufw is inactive",
        UfwPassesAll::Accept => "ufw's routed policy is ACCEPT",
    };
    if agent.owned.is_empty() {
        return Finding::new(
            Check::Exit,
            Status::Info,
            format!("{what}: it drops none of the exit's packets"),
        );
    }
    let rules: Vec<String> = uplinks
        .iter()
        .map(|&out| {
            let rule = UfwRule::RouteAllowOut {
                from: DeviceId::Gateway,
                out,
            };
            pasteable(&rule.to_string(), out)
        })
        .collect();
    let warning = Finding::new(
        Check::Exit,
        Status::Warn,
        format!(
            "{what}, so ufw filters nothing that enters on {}, whose forwarding flag the agent turned on; \
             table {EXIT_TABLE} alone drops what of it does not go to the exit devices",
            names(&agent.owned)
        ),
    );
    let rules = rules.join("; ");
    let cost = "everything else the host routes, such as the gateway's own forwarding and Docker's, then \
                needs a route rule too";
    match why {
        UfwPassesAll::NotInstalled => warning,
        UfwPassesAll::Inactive => warning.remedy(format!(
            "for ufw to filter it as well, enable ufw with its routed policy DROP and add {rules}; {cost}"
        )),
        UfwPassesAll::Accept => warning.remedy(format!(
            "for ufw to filter it as well, ufw default deny routed and add {rules}; {cost}"
        )),
    }
}

/// [`exit`]'s finding on the forward chains of other tables, for uplinks that are known and not empty.
fn exit_chains(uplinks: &[IfName], host: &ExitHost, ufw: &UfwStatus) -> Finding {
    let listed = match &host.chains {
        ForwardChains::Listed(listed) => listed,
        ForwardChains::Unreadable => {
            return Finding::new(Check::Exit, Status::Unknown, "cannot read the nftables chains")
                .remedy("listing them needs root");
        }
        ForwardChains::NotInstalled => {
            return Finding::new(
                Check::Exit,
                Status::Unknown,
                "cannot read the forward chains of other tables: nft is not installed",
            );
        }
        ForwardChains::Unparsable => {
            return Finding::new(
                Check::Exit,
                Status::Unknown,
                concat!(
                    "cannot read the forward chains of other tables: ",
                    "nft -j list chains printed no list of chains"
                ),
            )
            .remedy("an nft built without JSON support cannot list them");
        }
    };
    let routed = match ufw {
        UfwStatus::Active(lines) => exit_ufw_rules(uplinks, None).iter().all(|rule| rule.is_in(lines)),
        UfwStatus::NotInstalled | UfwStatus::Unreadable | UfwStatus::Inactive => false,
    };
    // ufw's finding judges its own table while ufw is active: green with the route rule, asking for it under
    // any policy but ACCEPT. Under ACCEPT a drop policy there is not ufw's: Docker, which shares the table,
    // sets it.
    let left_to_ufw = matches!(ufw, UfwStatus::Active(_))
        && (routed || host.forward_policy != Some(UfwForwardPolicy::Accept));
    let dropping: Vec<&ForwardChain> = listed
        .iter()
        .filter(|chain| chain.drops && chain.sees_ipv4() && !chain.is_ours())
        .filter(|chain| !(chain.ufw && left_to_ufw))
        .collect();
    if dropping.is_empty() {
        return Finding::new(
            Check::Exit,
            Status::Ok,
            "no forward chain of another table drops the exit's packets by its policy",
        );
    }
    let listed: Vec<String> = dropping
        .iter()
        .map(|chain| {
            if chain.docker {
                format!("{chain} (Docker)")
            } else if chain.ufw {
                format!("{chain} (ufw)")
            } else {
                chain.to_string()
            }
        })
        .collect();
    let mut remedies = Vec::new();
    if dropping.iter().any(|chain| chain.docker) {
        for &uplink in uplinks {
            for command in [
                format!("iptables -I {DOCKER_USER} -i hpk-gw0 -o {uplink} -j ACCEPT"),
                format!(
                    "iptables -I {DOCKER_USER} -i {uplink} -o hpk-gw0 -m conntrack \
                     --ctstate RELATED,ESTABLISHED -j ACCEPT"
                ),
            ] {
                remedies.push(pasteable(&command, uplink));
            }
        }
    }
    if dropping.iter().any(|chain| chain.ufw && !chain.docker) {
        for &out in uplinks {
            let rule = UfwRule::RouteAllowOut {
                from: DeviceId::Gateway,
                out,
            };
            remedies.push(pasteable(&rule.to_string(), out));
        }
    }
    let others: Vec<String> = dropping
        .iter()
        .filter(|chain| !chain.docker && !chain.ufw)
        .map(ToString::to_string)
        .collect();
    if !others.is_empty() {
        remedies.push(format!(
            "in {}, accept what enters on hpk-gw0 and leaves on {}, and its replies",
            others.join(", "),
            names(uplinks)
        ));
    }
    Finding::new(
        Check::Exit,
        Status::Warn,
        format!(
            "these forward chains drop by policy what their rules do not accept, the exit's packets too \
             unless a rule lets them through: {}",
            listed.join(", ")
        ),
    )
    .remedy(remedies.join("; "))
}

/// Resolves which active outer UDP tunnel ports may safely receive symmetric `notrack` in
/// `raw_prerouting` (`defense_accept`) and `raw_output` under `policy` and `ufw`
/// (`designs/udp-port-defense-firewall.md` §1.5, §3.2).
///
/// Under [`NotrackPolicy::Auto`], ports are included only when `ufw` is not installed, inactive, or
/// has an unrestricted allow rule (`ALLOW` / `ALLOW IN` from `Anywhere`) for that UDP port. When `ufw`
/// is unreadable, returns empty (fail-safe) so outbound-initiated replies on NAT-ed hosts never arrive
/// as `UNTRACKED` and get dropped by `ufw`'s default-deny input chain.
pub fn resolve_notrack_ports(policy: NotrackPolicy, active_ports: &[u16], ufw: &UfwStatus) -> Vec<u16> {
    let ports: BTreeSet<u16> = active_ports.iter().copied().filter(|&p| p != 0).collect();
    match policy {
        NotrackPolicy::Never => Vec::new(),
        NotrackPolicy::Always => ports.into_iter().collect(),
        NotrackPolicy::Auto => match ufw {
            UfwStatus::NotInstalled | UfwStatus::Inactive => ports.into_iter().collect(),
            UfwStatus::Unreadable => Vec::new(),
            UfwStatus::Active(lines) => ports
                .into_iter()
                .filter(|&port| UfwRule::AllowUdp(port).is_in(lines))
                .collect(),
        },
    }
}

/// Whether the running kernel supports a specific `nftables` expression or subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KernelSupport {
    /// `nft -c -f -` accepted the expression.
    Supported,
    /// `nft -c -f -` refused the expression (module missing or disabled in kernel).
    Unsupported,
    /// Could not probe: `nft -c` needs `CAP_NET_ADMIN`.
    Unreadable,
    /// There is no `nft` program.
    NotInstalled,
}

/// What the agent's configuration asks of Linux UDP port defense
/// (`designs/udp-port-defense-firewall.md` §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDefense {
    /// Configured enforcement posture (`Enforce`, `Monitor`, or `Off`).
    pub mode: DefenseMode,
    /// Configured `notrack` policy (`Auto`, `Always`, or `Never`).
    pub notrack: NotrackPolicy,
    /// Active outer UDP tunnel ports (`51820`–`51823`).
    pub active_ports: Vec<u16>,
}

/// What `doctor` probed on the Linux host for UDP port defense (`crate::read_defense_host`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefenseHost {
    /// Whether `inet hopak` currently carries both `raw_prerouting` and `raw_output`.
    pub raw_chains: NftTable,
    /// Whether the kernel supports `fib daddr type local` (`nft_fib_inet`).
    pub fib_inet: KernelSupport,
    /// Whether the kernel supports `log ... group 88` (`nfnetlink_log`).
    pub nflog: KernelSupport,
}

/// Judges the host's readiness for pre-conntrack outer UDP port defense
/// (`designs/udp-port-defense-firewall.md` §3.3):
/// 1. `raw_prerouting` and `raw_output` present in `inet hopak`,
/// 2. `nft_fib_inet` (`fib daddr type local`) kernel support,
/// 3. `nfnetlink_log` group 88 support (warns on degradation; enforcement and `NFT_MSG_GETOBJ`
///    counters still work),
/// 4. `notrack = always` safety against an active `ufw` lacking unrestricted port allow rules.
///
/// Returns an empty vector when `agent.mode == DefenseMode::Off`.
pub fn defense(agent: &AgentDefense, host: &DefenseHost, ufw: &UfwStatus) -> Vec<Finding> {
    if agent.mode == DefenseMode::Off {
        return Vec::new();
    }
    let mut findings = Vec::with_capacity(4);

    findings.push(match host.raw_chains {
        NftTable::Present => Finding::new(
            Check::Defense,
            Status::Ok,
            format!(
                "UDP defense raw_prerouting and raw_output chains are in force ({})",
                agent.mode
            ),
        ),
        NftTable::Absent => Finding::new(
            Check::Defense,
            Status::Fail,
            "UDP defense raw_prerouting/raw_output chains are missing from table inet hopak",
        )
        .remedy("restart hopakd so it reloads table inet hopak with UDP defense enabled"),
        NftTable::Unreadable => Finding::new(
            Check::Defense,
            Status::Unknown,
            "cannot inspect UDP defense chains in table inet hopak",
        )
        .remedy("listing table inet hopak needs root"),
        NftTable::NotInstalled => Finding::new(
            Check::Defense,
            Status::Fail,
            "nft is not installed; UDP defense cannot load raw_prerouting/raw_output",
        )
        .remedy("install nftables"),
    });

    findings.push(match host.fib_inet {
        KernelSupport::Supported => Finding::new(
            Check::Defense,
            Status::Ok,
            "kernel supports nft_fib_inet (fib daddr type local)",
        ),
        KernelSupport::Unsupported => Finding::new(
            Check::Defense,
            Status::Fail,
            "kernel lacks nft_fib_inet (fib daddr type local), required for safe raw_prerouting scoping",
        )
        .remedy("enable CONFIG_NFT_FIB_INET / load nft_fib_inet, or set defense = off"),
        KernelSupport::Unreadable => Finding::new(
            Check::Defense,
            Status::Unknown,
            "cannot probe nft_fib_inet kernel support",
        )
        .remedy("probing nftables kernel modules needs root"),
        KernelSupport::NotInstalled => Finding::new(
            Check::Defense,
            Status::Unknown,
            "cannot probe nft_fib_inet: nft is not installed",
        ),
    });

    findings.push(defense_nflog_finding(host.nflog));
    if let Some(notrack_warning) = defense_notrack_warning(agent, ufw) {
        findings.push(notrack_warning);
    }

    findings
}

fn defense_nflog_finding(nflog: KernelSupport) -> Finding {
    match nflog {
        KernelSupport::Supported => Finding::new(
            Check::Defense,
            Status::Ok,
            "kernel supports nfnetlink_log (nflog group 88 telemetry active)",
        ),
        KernelSupport::Unsupported => Finding::new(
            Check::Defense,
            Status::Warn,
            "kernel lacks nfnetlink_log: UDP defense runs without nflog group 88 telemetry (kernel drops \
             and NFT_MSG_GETOBJ Flood Mode counters stay active)",
        )
        .remedy("enable CONFIG_NETFILTER_NETLINK_LOG / load nfnetlink_log for repeat-offender escalation"),
        KernelSupport::Unreadable => Finding::new(
            Check::Defense,
            Status::Unknown,
            "cannot probe nfnetlink_log kernel support",
        )
        .remedy("probing nftables kernel modules needs root"),
        KernelSupport::NotInstalled => Finding::new(
            Check::Defense,
            Status::Unknown,
            "cannot probe nfnetlink_log: nft is not installed",
        ),
    }
}

fn defense_notrack_warning(agent: &AgentDefense, ufw: &UfwStatus) -> Option<Finding> {
    if agent.notrack != NotrackPolicy::Always {
        return None;
    }
    let UfwStatus::Active(lines) = ufw else {
        return None;
    };
    let unprotected: Vec<u16> = agent
        .active_ports
        .iter()
        .copied()
        .filter(|&port| port != 0 && !UfwRule::AllowUdp(port).is_in(lines))
        .collect::<BTreeSet<u16>>()
        .into_iter()
        .collect();
    if unprotected.is_empty() {
        return None;
    }
    let ports_str = unprotected
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let cmds = unprotected
        .iter()
        .map(|port| format!("sudo ufw allow {port}/udp"))
        .collect::<Vec<_>>()
        .join(" and ");
    Some(
        Finding::new(
            Check::Defense,
            Status::Warn,
            format!(
                "defense_notrack = always while ufw is active without unrestricted allow rules for UDP \
                 port(s) {ports_str}: outbound-initiated replies may be dropped as UNTRACKED"
            ),
        )
        .remedy(format!("set defense_notrack = auto, or run {cmds}")),
    )
}

/// The worst status among findings, `Ok` for none: what `doctor` sums up as green or not.
pub fn worst(findings: &[Finding]) -> Status {
    findings
        .iter()
        .map(|finding| finding.status)
        .max()
        .unwrap_or(Status::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_releases_are_read_by_their_major_and_minor_number() {
        assert_eq!(kernel_version("7.2.15-1-omarchy"), Some((7, 2)));
        assert_eq!(kernel_version("6.17-rc1"), Some((6, 17)));
        assert_eq!(kernel_version("6.1.0-28-amd64"), Some((6, 1)));
        assert_eq!(kernel_version("linux"), None);
    }

    #[test]
    fn ufw_lines_are_split_on_their_columns() {
        let line = UfwLine::parse("Anywhere (v6) on hpk0      ALLOW       Anywhere (v6)            # hopak")
            .unwrap();
        assert_eq!(
            (
                line.to.as_str(),
                line.action.as_str(),
                line.from.as_str(),
                line.v6
            ),
            ("Anywhere on hpk0", "ALLOW", "Anywhere", true)
        );
        assert_eq!(
            UfwLine::parse("To                         Action      From"),
            None
        );
        assert_eq!(
            UfwLine::parse("--                         ------      ----"),
            None
        );
    }
}
