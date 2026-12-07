//! Reading what `hopak doctor` judges (DESIGN.md section 15.5): sysctls, the boot id and the kernel release
//! under `/proc`, ufw's forward policy in its defaults file, and the output of `ufw status`, `nft list
//! table` and `nft -j list chains`. Nothing here writes anything; the forwarding flags are written by
//! [`crate::Forwarding`] and [`crate::Uplinks`], which read them through a [`Proc`].
//!
//! The `/proc` reads are plain blocking file reads of a few bytes; a driver on the agent's runtime calls
//! them from `spawn_blocking`. The programs are run as children under a time-out.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use hopak_core::DeviceId;
use tokio::process::Command;

use crate::doctor::{
    DefenseHost, Flag, ForwardChains, ForwardingFlags, InterfaceForwarding, KernelSupport, NftTable,
    UfwStatus,
};
use crate::error::{NftError, ProbeError};
use crate::nflog::{NFLOG_GROUP, NFLOG_SNAPLEN};
use crate::nft::{Nft, spawn_command};
use crate::uplink::{EXIT_TABLE, IfName};

/// How long `ufw status` may take before it is killed.
const UFW_TIMEOUT: Duration = Duration::from_secs(10);

/// The sysctls and the kernel release, read from a `/proc` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    root: PathBuf,
}

impl Proc {
    /// The `/proc` at `root`; tests point it at a directory of their own.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The kernel release, `/proc/sys/kernel/osrelease`, as `uname -r` prints it.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Read`] if the file cannot be read.
    pub fn kernel_release(&self) -> Result<String, ProbeError> {
        let path = self.root.join("sys/kernel/osrelease");
        let text = std::fs::read_to_string(&path).map_err(|source| ProbeError::Read { path, source })?;
        Ok(text.trim().to_owned())
    }

    /// A sysctl flag such as `net.ipv4.ip_forward`: on, off, or missing when the file does not exist.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Key`] for a key that is not a sysctl name, and [`ProbeError::Read`] for a file that
    /// exists and cannot be read.
    pub fn flag(&self, key: &str) -> Result<Flag, ProbeError> {
        let path = self.sysctl_path(key)?;
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(match text.trim() {
                "0" => Flag::Off,
                _ => Flag::On,
            }),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(Flag::Missing),
            Err(source) => Err(ProbeError::Read { path, source }),
        }
    }

    /// The forwarding flags the doctor reports (DESIGN.md sections 6.7 and 9.2): the global switches and,
    /// for each device, the IPv4 flag and the IPv6 `force_forwarding` flag, and the host's container and VM
    /// bridges ([`Self::bridges`]). A flag that cannot be read is reported as missing.
    pub fn forwarding(&self, devices: &[DeviceId]) -> ForwardingFlags {
        let read = |key: &str| self.flag(key).unwrap_or(Flag::Missing);
        ForwardingFlags {
            ipv4: read("net.ipv4.ip_forward"),
            ipv6: read("net.ipv6.conf.all.forwarding"),
            interfaces: devices
                .iter()
                .map(|device| InterfaceForwarding {
                    device: *device,
                    ipv4: read(&format!("net.ipv4.conf.{}.forwarding", device.interface())),
                    ipv6_force: read(&format!("net.ipv6.conf.{}.force_forwarding", device.interface())),
                })
                .collect(),
            bridges: self.bridges(),
        }
    }

    /// The bridges of containers and virtual machines among the host's interfaces, such as `docker0`, from
    /// the names under `sys/net/ipv4/conf`, sorted; none when that cannot be read. A `veth` is one end of a
    /// container's link, not a bridge, and is left out.
    pub fn bridges(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.root.join("sys/net/ipv4/conf")) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| !name.starts_with("veth") && crate::netlink::is_virtual(name))
            .collect();
        names.sort_unstable();
        names
    }

    /// Whether IPv6 is disabled on a device's interface, its `disable_ipv6` flag; missing if the interface
    /// or IPv6 itself does not exist.
    pub fn ipv6_disabled(&self, device: DeviceId) -> Flag {
        self.flag(&format!("net.ipv6.conf.{}.disable_ipv6", device.interface()))
            .unwrap_or(Flag::Missing)
    }

    /// The IPv4 forwarding flag of an uplink, `net.ipv4.conf.<uplink>.forwarding` (DESIGN.md section 9.2,
    /// row 138): on, off, or missing when the interface does not exist.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Read`] for a file that exists and cannot be read.
    pub fn uplink_forwarding(&self, uplink: IfName) -> Result<Flag, ProbeError> {
        let path = self.uplink_forwarding_path(uplink);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(match text.trim() {
                "0" => Flag::Off,
                _ => Flag::On,
            }),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(Flag::Missing),
            Err(source) => Err(ProbeError::Read { path, source }),
        }
    }

    /// The file of an uplink's IPv4 forwarding flag. The name is one path component, which [`IfName`]
    /// keeps inside `conf`: a `.` in it, as in the VLAN `eth0.100`, is part of the name.
    pub(crate) fn uplink_forwarding_path(&self, uplink: IfName) -> PathBuf {
        self.root
            .join("sys/net/ipv4/conf")
            .join(uplink.as_str())
            .join("forwarding")
    }

    /// The id of the running boot, `/proc/sys/kernel/random/boot_id`, without its line end: the uplinks'
    /// ownership record names it (DESIGN.md section 9.2).
    ///
    /// # Errors
    ///
    /// [`ProbeError::Read`] if the file cannot be read.
    pub fn boot_id(&self) -> Result<String, ProbeError> {
        let path = self.root.join("sys/kernel/random/boot_id");
        let text = std::fs::read_to_string(&path).map_err(|source| ProbeError::Read { path, source })?;
        Ok(text.trim().to_owned())
    }

    /// The file of a sysctl key. Each dot-separated part must be a plain name, so the path stays inside
    /// `sys`.
    pub(crate) fn sysctl_path(&self, key: &str) -> Result<PathBuf, ProbeError> {
        let parts: Vec<&str> = key.split('.').collect();
        let plain = |part: &&str| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        };
        if parts.len() < 2 || !parts.iter().all(plain) {
            return Err(ProbeError::Key { key: key.to_owned() });
        }
        Ok(parts
            .iter()
            .fold(self.root.join("sys"), |path, part| path.join(part)))
    }
}

impl Default for Proc {
    /// `/proc`.
    fn default() -> Self {
        Self::new("/proc")
    }
}

/// Runs `ufw status` in the C locale and reads its answer. ufw reads its rules only as root; for any other
/// user it says so, and the status is [`UfwStatus::Unreadable`]: the doctor then reports "cannot read"
/// rather than guessing.
///
/// # Errors
///
/// [`ProbeError::Run`] if the program cannot be run for another reason than its absence, and
/// [`ProbeError::TimedOut`].
pub async fn read_ufw_status(program: &Path) -> Result<UfwStatus, ProbeError> {
    // ufw translates its output through Python's gettext, which reads `LANGUAGE` before `LC_ALL`: the
    // untranslated text is the one parsed here.
    let mut command = Command::new(program);
    command
        .arg("status")
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let run = async {
        let child = spawn_command(&mut command).await?;
        child.wait_with_output().await
    };
    let output = match tokio::time::timeout(UFW_TIMEOUT, run).await {
        Err(_) => {
            return Err(ProbeError::TimedOut {
                program: program.to_owned(),
            });
        }
        Ok(Err(source)) if source.kind() == io::ErrorKind::NotFound => return Ok(UfwStatus::NotInstalled),
        Ok(Err(source)) => {
            return Err(ProbeError::Run {
                program: program.to_owned(),
                source,
            });
        }
        Ok(Ok(output)) => output,
    };
    if !output.status.success() {
        return Ok(UfwStatus::Unreadable);
    }
    Ok(UfwStatus::parse(&String::from_utf8_lossy(&output.stdout)))
}

/// What ufw does with a packet it forwards and no rule matches: `DEFAULT_FORWARD_POLICY` in
/// `/etc/default/ufw` (DESIGN.md sections 9.2 and 11.1, row 138).
///
/// `ufw status verbose` cannot tell it on a gateway that keeps the global forwarding switches off: it then
/// says `disabled (routed)` whatever the policy, while ufw's forward chain still applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UfwForwardPolicy {
    /// `ACCEPT`: forwarded packets pass unless a rule drops them.
    Accept,
    /// `DROP`: forwarded packets need a route rule.
    Drop,
    /// `REJECT`: as `DROP`, answered with an error.
    Reject,
}

impl UfwForwardPolicy {
    /// The policy that a text in the format of `/etc/default/ufw` sets: the last
    /// `DEFAULT_FORWARD_POLICY=<value>` line, its value in double or single quotes or none, in any case.
    /// `None` if no line sets it, or the last one sets a value ufw does not know.
    pub fn from_defaults(text: &str) -> Option<Self> {
        let value = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.strip_prefix("DEFAULT_FORWARD_POLICY"))
            .filter_map(|rest| rest.trim_start().strip_prefix('='))
            .next_back()?
            .trim();
        let value = ["\"", "'"]
            .iter()
            .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
            .unwrap_or(value);
        match value.to_ascii_uppercase().as_str() {
            "ACCEPT" => Some(Self::Accept),
            "DROP" => Some(Self::Drop),
            "REJECT" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// The most bytes of `/etc/default/ufw` that are read: the file has some 50 lines.
const MAX_UFW_DEFAULTS: u64 = 64 * 1024;

/// Reads ufw's forward policy from its defaults file, normally `/etc/default/ufw`, which any user may read:
/// `None` if the file does not exist, as without ufw, or sets no policy ufw knows
/// ([`UfwForwardPolicy::from_defaults`]). Only the first 64 KiB are read.
///
/// Blocking: a driver on a runtime calls it from `spawn_blocking`.
///
/// # Errors
///
/// [`ProbeError::Read`] if the file exists and cannot be read.
pub fn read_ufw_forward_policy(path: &Path) -> Result<Option<UfwForwardPolicy>, ProbeError> {
    use std::io::Read as _;

    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ProbeError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_UFW_DEFAULTS)
        .read_to_end(&mut bytes)
        .map_err(|source| ProbeError::Read {
            path: path.to_owned(),
            source,
        })?;
    Ok(UfwForwardPolicy::from_defaults(&String::from_utf8_lossy(&bytes)))
}

/// Whether table `inet hopak-exit` is in the ruleset, by `nft list table` (DESIGN.md section 8.3, row
/// 138): `doctor` reports it missing while the agent owns an uplink flag. Without `CAP_NET_ADMIN` the
/// answer is [`NftTable::Unreadable`].
///
/// # Errors
///
/// The errors of running `nft` other than a refusal for lack of privilege.
pub async fn read_exit_table(nft: &Nft) -> Result<NftTable, NftError> {
    presence(nft.list(EXIT_TABLE).await)
}

/// The ruleset's base chains on the forward hook, by `nft -j list chains` (DESIGN.md section 9.2, row 138):
/// `doctor` reports those of other tables whose policy is drop, which judge the exit's packets as well.
/// Without `CAP_NET_ADMIN` the answer is [`ForwardChains::Unreadable`], and without `nft`
/// [`ForwardChains::NotInstalled`]. Chains that `iptables-legacy` keeps outside nftables are not seen.
///
/// # Errors
///
/// The errors of running `nft` other than a refusal for lack of privilege, as an `nft` built without JSON.
pub async fn read_forward_chains(nft: &Nft) -> Result<ForwardChains, NftError> {
    match nft.list_chains().await {
        Ok(json) => Ok(ForwardChains::parse(&json)),
        Err(NftError::Permission { .. }) => Ok(ForwardChains::Unreadable),
        Err(NftError::Spawn { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(ForwardChains::NotInstalled)
        }
        Err(error) => Err(error),
    }
}

/// Whether table `inet hopak` is in the ruleset, by `nft list table`. Without `CAP_NET_ADMIN` the answer
/// is [`NftTable::Unreadable`].
///
/// # Errors
///
/// The errors of running `nft` other than a refusal for lack of privilege.
pub async fn read_nft_table(nft: &Nft) -> Result<NftTable, NftError> {
    presence(nft.list_table().await)
}

/// Probes table `inet hopak` defense chains and kernel `nft_fib_inet` / `nfnetlink_log` support using
/// read-only `nft list table` and dry-run `nft -c -f -` checks (`designs/udp-port-defense-firewall.md` §3.3).
///
/// # Errors
///
/// Unexpected `nft` execution errors other than missing privilege, missing binary, or kernel refusal of
/// the probed expression.
pub async fn read_defense_host(nft: &Nft) -> Result<DefenseHost, NftError> {
    let raw_chains = match nft.list_table().await {
        Ok(Some(text)) => {
            if text.contains("chain raw_prerouting {") && text.contains("chain raw_output {") {
                NftTable::Present
            } else {
                NftTable::Absent
            }
        }
        Ok(None) => NftTable::Absent,
        Err(NftError::Permission { .. }) => NftTable::Unreadable,
        Err(NftError::Spawn { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            NftTable::NotInstalled
        }
        Err(error) => return Err(error),
    };

    let fib_script = "\
table inet hopak_probe_fib {
\tchain test {
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tfib daddr type local accept
\t}
}
";
    let nflog_script = format!(
        "\
table inet hopak_probe_nflog {{
\tchain test {{
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tlog prefix \"hpk:probe \" group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}
\t}}
}}
"
    );

    let fib_inet = probe_kernel_expr(nft, fib_script).await?;
    let nflog = probe_kernel_expr(nft, &nflog_script).await?;
    Ok(DefenseHost {
        raw_chains,
        fib_inet,
        nflog,
    })
}

async fn probe_kernel_expr(nft: &Nft, script: &str) -> Result<KernelSupport, NftError> {
    match nft.check_text(script).await {
        Ok(()) => Ok(KernelSupport::Supported),
        Err(NftError::Failed { .. }) => Ok(KernelSupport::Unsupported),
        Err(NftError::Permission { .. }) => Ok(KernelSupport::Unreadable),
        Err(NftError::Spawn { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(KernelSupport::NotInstalled)
        }
        Err(error) => Err(error),
    }
}

/// What a listing of a table says of its presence.
fn presence(listed: Result<Option<String>, NftError>) -> Result<NftTable, NftError> {
    match listed {
        Ok(Some(_)) => Ok(NftTable::Present),
        Ok(None) => Ok(NftTable::Absent),
        Err(NftError::Permission { .. }) => Ok(NftTable::Unreadable),
        Err(NftError::Spawn { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(NftTable::NotInstalled)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_leaves_proc_sys_is_refused() {
        let proc = Proc::new("/nonexistent");
        for key in [
            "net..ip_forward",
            "net.ipv4.ip_forward/../../x",
            "single",
            "net.ipv4. x",
        ] {
            let err = proc.flag(key).unwrap_err();
            assert!(matches!(err, ProbeError::Key { .. }), "{key}: {err:?}");
        }
        assert_eq!(
            proc.sysctl_path("net.ipv6.conf.hpk-gw0.force_forwarding")
                .unwrap(),
            Path::new("/nonexistent/sys/net/ipv6/conf/hpk-gw0/force_forwarding")
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_flag_that_does_not_exist_is_missing() {
        let proc = Proc::new("/nonexistent");
        assert_eq!(proc.flag("net.ipv4.ip_forward").unwrap(), Flag::Missing);
        assert_eq!(proc.ipv6_disabled(DeviceId::Mesh), Flag::Missing);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_uplinks_flag_is_one_path_component_so_a_vlan_name_keeps_its_dot() {
        let proc = Proc::new("/nonexistent");
        let vlan = IfName::new("eth0.100").unwrap();
        assert_eq!(
            proc.uplink_forwarding_path(vlan),
            Path::new("/nonexistent/sys/net/ipv4/conf/eth0.100/forwarding")
        );
        assert_eq!(vlan.forwarding_key(), "net.ipv4.conf.eth0/100.forwarding");
        assert_eq!(proc.uplink_forwarding(vlan).unwrap(), Flag::Missing);
        assert!(matches!(proc.boot_id(), Err(ProbeError::Read { .. })));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ufws_forward_policy_is_the_last_line_that_sets_it() {
        let read = UfwForwardPolicy::from_defaults;
        assert_eq!(
            read("DEFAULT_FORWARD_POLICY=\"DROP\"\n"),
            Some(UfwForwardPolicy::Drop)
        );
        assert_eq!(
            read("DEFAULT_FORWARD_POLICY='reject'"),
            Some(UfwForwardPolicy::Reject)
        );
        assert_eq!(
            read("  DEFAULT_FORWARD_POLICY = ACCEPT \n"),
            Some(UfwForwardPolicy::Accept)
        );
        let both = concat!(
            "DEFAULT_FORWARD_POLICY=\"DROP\"\n",
            "# DEFAULT_FORWARD_POLICY=\"REJECT\"\n",
            "DEFAULT_FORWARD_POLICY=\"ACCEPT\"\n"
        );
        assert_eq!(read(both), Some(UfwForwardPolicy::Accept));
        for none in [
            "",
            "# DEFAULT_FORWARD_POLICY=\"DROP\"",
            "DEFAULT_INPUT_POLICY=\"DROP\"",
            "DEFAULT_FORWARD_POLICY=\"SOMETIMES\"",
            "DEFAULT_FORWARD_POLICY_X=\"DROP\"",
            "DEFAULT_FORWARD_POLICY=\"DROP'",
        ] {
            assert_eq!(read(none), None, "{none:?}");
        }
        assert_eq!(
            read_ufw_forward_policy(Path::new("/nonexistent/ufw")).unwrap(),
            None
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_missing_ufw_is_not_installed() {
        let status = read_ufw_status(Path::new("/nonexistent/ufw")).await.unwrap();
        assert_eq!(status, UfwStatus::NotInstalled);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn a_ufw_that_refuses_is_unreadable() {
        // `false` stands for ufw run without root, which prints its refusal and fails.
        let status = read_ufw_status(Path::new("false")).await.unwrap();
        assert_eq!(status, UfwStatus::Unreadable);
    }
}
