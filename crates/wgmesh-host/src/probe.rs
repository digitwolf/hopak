//! Reading what `wgmesh doctor` judges (DESIGN.md section 15.5): sysctls and the kernel release under
//! `/proc`, and the output of `ufw status` and `nft list table`. Nothing here writes anything; the agent's
//! own forwarding flags are written by [`crate::Forwarding`], which reads them through a [`Proc`].
//!
//! The `/proc` reads are plain blocking file reads of a few bytes; a driver on the agent's runtime calls
//! them from `spawn_blocking`. The programs are run as children under a time-out.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;
use wgmesh_core::DeviceId;

use crate::doctor::{Flag, ForwardingFlags, InterfaceForwarding, NftTable, UfwStatus};
use crate::error::{NftError, ProbeError};
use crate::nft::Nft;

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
    /// for each device, the IPv4 flag and the IPv6 `force_forwarding` flag. A flag that cannot be read is
    /// reported as missing.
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
        }
    }

    /// Whether IPv6 is disabled on a device's interface, its `disable_ipv6` flag; missing if the interface
    /// or IPv6 itself does not exist.
    pub fn ipv6_disabled(&self, device: DeviceId) -> Flag {
        self.flag(&format!("net.ipv6.conf.{}.disable_ipv6", device.interface()))
            .unwrap_or(Flag::Missing)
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
    let run = Command::new(program)
        .arg("status")
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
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

/// Whether table `inet wgmesh` is in the ruleset, by `nft list table`. Without `CAP_NET_ADMIN` the answer
/// is [`NftTable::Unreadable`].
///
/// # Errors
///
/// The errors of running `nft` other than a refusal for lack of privilege.
pub async fn read_nft_table(nft: &Nft) -> Result<NftTable, NftError> {
    match nft.list_table().await {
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
            proc.sysctl_path("net.ipv6.conf.wgm-gw0.force_forwarding")
                .unwrap(),
            Path::new("/nonexistent/sys/net/ipv6/conf/wgm-gw0/force_forwarding")
        );
    }

    #[test]
    fn a_flag_that_does_not_exist_is_missing() {
        let proc = Proc::new("/nonexistent");
        assert_eq!(proc.flag("net.ipv4.ip_forward").unwrap(), Flag::Missing);
        assert_eq!(proc.ipv6_disabled(DeviceId::Mesh), Flag::Missing);
    }

    #[tokio::test]
    async fn a_missing_ufw_is_not_installed() {
        let status = read_ufw_status(Path::new("/nonexistent/ufw")).await.unwrap();
        assert_eq!(status, UfwStatus::NotInstalled);
    }

    #[tokio::test]
    async fn a_ufw_that_refuses_is_unreadable() {
        // `false` stands for ufw run without root, which prints its refusal and fails.
        let status = read_ufw_status(Path::new("false")).await.unwrap();
        assert_eq!(status, UfwStatus::Unreadable);
    }
}
