//! The checks of `wgmesh doctor` that milestone M1 needs (DESIGN.md section 15.5), as pure functions from
//! what was read on the host to a [`Finding`].
//!
//! Reading is the work of [`Proc`](crate::Proc), [`read_ufw_status`](crate::read_ufw_status),
//! [`read_nft_table`](crate::read_nft_table) and
//! [`LinuxHost::lan_addresses`](crate::LinuxHost::lan_addresses); judging is here, so every verdict is
//! tested with chosen inputs. Nothing here changes the host. The commands that would fix a finding come
//! from [`setup`](crate::setup), and the binary runs them after the user confirms.

use std::fmt;
use std::net::IpAddr;

use wgmesh_core::DeviceId;
use wgmesh_proto::Roles;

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
    /// Table `inet wgmesh`.
    NftTable,
    /// IPv6 on the mesh interface.
    Ipv6,
    /// The LAN address against the one recorded.
    LanAddress,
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

/// One result of `wgmesh doctor`.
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
            format!("kernel {major}.{minor} has no WireGuard; wgmesh needs Linux 5.6 or later"),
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

/// The forwarding flags against what the agent does with them.
///
/// In milestone M1 wgmesh forwards nothing and writes no sysctl (`agent_forwards` false): every flag
/// should be off, and M1's exit criterion 5 wants `ip_forward` at 0. A flag that is on was set by
/// something else, such as the interim star or Docker; the forward chain's final drop still keeps mesh
/// and spoke traffic off the LAN (DESIGN.md section 8.3), so that is a warning. From M2 a gateway or relay
/// sets the flags of its interfaces (`agent_forwards` true), and one that is off was reset behind it.
pub fn forwarding(flags: &ForwardingFlags, agent_forwards: bool) -> Finding {
    if flags.ipv4 == Flag::Missing || flags.ipv6 == Flag::Missing {
        return Finding::new(
            Check::Forwarding,
            Status::Unknown,
            "cannot read the forwarding sysctls",
        );
    }
    let mut on = Vec::new();
    if flags.ipv4 == Flag::On {
        on.push("net.ipv4.ip_forward".to_owned());
    }
    if flags.ipv6 == Flag::On {
        on.push("net.ipv6.conf.all.forwarding".to_owned());
    }
    let mut off = Vec::new();
    for interface in &flags.interfaces {
        let name = interface.device.interface();
        for (flag, key) in [
            (interface.ipv4, format!("net.ipv4.conf.{name}.forwarding")),
            (
                interface.ipv6_force,
                format!("net.ipv6.conf.{name}.force_forwarding"),
            ),
        ] {
            match flag {
                Flag::On if !agent_forwards => on.push(key),
                Flag::Off | Flag::Missing if agent_forwards => off.push(key),
                Flag::On | Flag::Off | Flag::Missing => {}
            }
        }
    }
    if agent_forwards && !off.is_empty() {
        return Finding::new(
            Check::Forwarding,
            Status::Fail,
            format!("off although this node forwards: {}", off.join(", ")),
        )
        .remedy("the agent sets them again on its idle tick; something resets them");
    }
    if !agent_forwards && !on.is_empty() {
        return Finding::new(
            Check::Forwarding,
            Status::Warn,
            format!("on although wgmesh forwards nothing yet: {}", on.join(", ")),
        )
        .remedy(concat!(
            "find what sets them (the interim star, Docker); ",
            "table inet wgmesh still drops mesh traffic to the LAN"
        ));
    }
    let summary = if agent_forwards {
        "the flags this node forwards with are on"
    } else {
        "forwarding is off; wgmesh forwards nothing in this milestone"
    };
    Finding::new(Check::Forwarding, Status::Ok, summary)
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
    /// Anywhere on wgm0           ALLOW       Anywhere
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

impl UfwLine {
    fn parse(line: &str) -> Option<Self> {
        let line = line
            .split_once(" # ")
            .map_or(line, |(rule, _comment)| rule)
            .trim();
        let columns: Vec<&str> = line
            .split("  ")
            .map(str::trim)
            .filter(|column| !column.is_empty())
            .collect();
        let [to, action, from] = columns.as_slice() else {
            return None;
        };
        if *to == "To" || to.starts_with("--") {
            return None;
        }
        let v6 = to.contains("(v6)") || from.contains("(v6)");
        let strip = |column: &str| column.replace(" (v6)", "");
        Some(Self {
            to: strip(to),
            action: (*action).to_owned(),
            from: strip(from),
            v6,
        })
    }
}

/// A ufw rule that a node's roles need (DESIGN.md section 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UfwRule {
    /// `ufw allow in on <if>`: what arrives on a WireGuard interface goes to table `inet wgmesh`, whose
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
        }
    }

    /// Whether the rules hold this one: its IPv4 line, and its IPv6 line too where ufw keeps IPv6 rules.
    fn is_in(self, lines: &[UfwLine]) -> bool {
        let v6_kept = lines.iter().any(|line| line.v6);
        let has = |v6: bool| lines.iter().any(|line| line.v6 == v6 && self.is(line));
        has(false) && (!v6_kept || has(true))
    }
}

impl fmt::Display for UfwRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.argv().join(" "))
    }
}

/// What decides the ufw rules a node needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfwNeeds {
    /// The node's roles.
    pub roles: Roles,
    /// The UDP port of the mesh device, if the node should accept direct paths from outside: a node with
    /// static endpoints.
    pub inbound_wg_port: Option<u16>,
    /// The UDP port of the spoke device, which a gateway's spokes connect to.
    pub gateway_port: u16,
    /// Whether the agent forwards between its devices, which it does from milestone M2.
    pub forwarding: bool,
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
    if relay && needs.forwarding {
        rules.push(UfwRule::RouteAllow {
            from: DeviceId::Mesh,
            to: DeviceId::Mesh,
        });
    }
    rules
}

/// The rules of `needed` that the status does not show. All of them when the status cannot be read, none
/// when ufw is absent or inactive.
pub fn missing_ufw_rules(status: &UfwStatus, needed: &[UfwRule]) -> Vec<UfwRule> {
    match status {
        UfwStatus::NotInstalled | UfwStatus::Inactive => Vec::new(),
        UfwStatus::Unreadable => needed.to_vec(),
        UfwStatus::Active(lines) => needed.iter().copied().filter(|rule| !rule.is_in(lines)).collect(),
    }
}

/// The ufw rules against what the node's roles need. ufw's drops are final like ours, so a missing
/// `allow in on wgm0` blocks what table `inet wgmesh` accepts (DESIGN.md section 8.3).
pub fn ufw(status: &UfwStatus, needed: &[UfwRule]) -> Finding {
    match status {
        UfwStatus::NotInstalled => Finding::new(Check::Ufw, Status::Info, "ufw is not installed"),
        UfwStatus::Inactive => Finding::new(Check::Ufw, Status::Info, "ufw is inactive"),
        UfwStatus::Unreadable => Finding::new(Check::Ufw, Status::Unknown, "cannot read the ufw rules")
            .remedy("ufw shows its rules to root only: run as root"),
        UfwStatus::Active(_) => {
            let missing = missing_ufw_rules(status, needed);
            if missing.is_empty() {
                return Finding::new(Check::Ufw, Status::Ok, "ufw has the rules this node's roles need");
            }
            let list: Vec<String> = missing.iter().map(ToString::to_string).collect();
            Finding::new(Check::Ufw, Status::Fail, format!("missing: {}", list.join("; ")))
                .remedy("sudo wgmesh setup --ufw")
        }
    }
}

/// Whether table `inet wgmesh` is in the ruleset.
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

/// Table `inet wgmesh`: the authoritative destination filter (DESIGN.md section 8.3).
pub fn nft_table(table: NftTable) -> Finding {
    match table {
        NftTable::Present => Finding::new(Check::NftTable, Status::Ok, "table inet wgmesh is in force"),
        NftTable::Absent => Finding::new(Check::NftTable, Status::Fail, "table inet wgmesh is missing")
            .remedy("the agent applies it with its first netmap; restart wgmeshd if it is running"),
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
/// `wgm0` whatever the host's default is (DESIGN.md section 7.1). `disable_ipv6` is the flag read.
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
/// (DESIGN.md section 1.5): a host that lost it needs a DHCP reservation.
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
        None => Finding::new(
            Check::LanAddress,
            Status::Info,
            format!("no LAN address recorded; this host has {}", list()),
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
        let line = UfwLine::parse("Anywhere (v6) on wgm0      ALLOW       Anywhere (v6)            # wgmesh")
            .unwrap();
        assert_eq!(
            (
                line.to.as_str(),
                line.action.as_str(),
                line.from.as_str(),
                line.v6
            ),
            ("Anywhere on wgm0", "ALLOW", "Anywhere", true)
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
