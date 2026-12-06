//! The forwarding flags of the agent's own interfaces (DESIGN.md sections 6.7 and 9.2): which flags a node's
//! roles need, and how the host is brought to them, by reading each flag first and writing only one that
//! differs.
//!
//! A gateway forwards between `hpk-gw0` and `hpk0`, both ways, and the kernel asks the flag of the interface
//! a packet arrives on: `net.ipv4.conf.<if>.forwarding` for IPv4 and `net.ipv6.conf.<if>.force_forwarding`
//! for IPv6, which Linux 6.17 added and which holds whatever `net.ipv6.conf.all.forwarding` says. So a
//! gateway's host state wants those four on. Nothing here reads or writes `all`, `default`,
//! `net.ipv4.ip_forward` or a flag of any other interface. The flags only say whether a packet that arrives
//! on an interface may be forwarded at all; the forward chain of table `inet hopak` says which (section
//! 8.3).
//!
//! The rules, which [`LinuxHost::apply`](crate::LinuxHost::apply) follows with a [`Forwarding`]:
//!
//! - **Read first.** A flag that is on already is not written, so a container whose `/proc/sys` is read-only
//!   but whose values are right needs no write.
//! - **Under the table.** A wanted flag is set last in an apply, and only while the state's own table is in
//!   force, as the same apply listed or wrote it; a flag that no state wants any more is cleared first,
//!   before anything else changes. While no table of the agent's is known to be in force, as after
//!   `nft flush ruleset` with an `nft` that then fails, the flags it keeps are off
//!   ([`FlagChange::Suspended`]) until an apply has its table in force again.
//! - **All or none.** On a kernel without `force_forwarding` (before Linux 6.17) no flag is written: the
//!   agent refuses to forward for the gateway role there (section 6.7) and says so ([`Forwarding::refused`]).
//!   It clears no flag either: what the host forwards then follows its own switches, `net.ipv4.ip_forward`
//!   and `net.ipv6.conf.all.forwarding`, which is the manual alternative of section 6.7, with the forward
//!   chain as the boundary. So IPv4 still passes the chain on a host whose IPv4 switch is on.
//! - **A fault stops nothing else.** A flag that cannot be read or written is a [`FlagFault`]: the other
//!   flags and the rest of the host state are applied, and the next apply tries again.
//! - **Resets are found.** A wanted flag that an earlier apply of this run saw on and that is off now was
//!   reset behind the agent, as a write of 0 to `net.ipv6.conf.all.forwarding` or a change of
//!   `net.ipv4.ip_forward` does (section 6.7): it is set again and counted ([`Forwarding::resets`]). An
//!   interface that was deleted and created again since, as the kernel backend creates a device deleted
//!   behind it, starts from the `default` flags: one found off there is set, and no reset.
//! - **Cleared when the role goes.** A flag that a state of this run wanted and the current state does not
//!   is set to 0, also one that was on before the agent wanted it. After a restart the agent does not know
//!   what an earlier run wanted: a role that went away while it was stopped leaves its flags as they are.
//!   The forward chain of every netmap's table names both `hpk0` and `hpk-gw0`, so it still drops what no
//!   rule accepts, from the spokes that a former gateway's `hpk-gw0` may still hold too (section 8.3,
//!   ISSUES #55).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::PathBuf;

use hopak_core::{DeviceId, Netmap};
use hopak_proto::Roles;

use crate::doctor::Flag;
use crate::error::ProbeError;
use crate::probe::Proc;

/// A forwarding flag of one of the agent's own interfaces (DESIGN.md sections 6.7 and 9.2).
///
/// It orders by address family, then by device, which is the order in which a [`crate::HostState`] lists
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForwardFlag {
    /// `net.ipv4.conf.<if>.forwarding`: IPv4 packets that arrive on the interface may be forwarded.
    Ipv4(DeviceId),
    /// `net.ipv6.conf.<if>.force_forwarding`: IPv6 packets that arrive on the interface may be forwarded,
    /// whatever `net.ipv6.conf.all.forwarding` says. Linux 6.17 added it.
    Ipv6(DeviceId),
}

impl ForwardFlag {
    /// The flags the roles of `netmap` need on: on a gateway, which has the spoke device, both flags of
    /// `hpk0` and of `hpk-gw0`; on a relay, `net.ipv6.conf.hpk0.force_forwarding` (DESIGN.md section 6.7);
    /// on any other node none. Sorted.
    pub fn wanted_by(netmap: &Netmap) -> Vec<Self> {
        let mut flags = BTreeSet::new();
        if netmap.gateway().is_some() {
            for device in [DeviceId::Mesh, DeviceId::Gateway] {
                flags.insert(Self::Ipv4(device));
                flags.insert(Self::Ipv6(device));
            }
        }
        if netmap.roles().contains(Roles::RELAY) {
            flags.insert(Self::Ipv6(DeviceId::Mesh));
        }
        if netmap.roles().contains(Roles::EXIT) {
            flags.insert(Self::Ipv4(DeviceId::Mesh));
            flags.insert(Self::Ipv6(DeviceId::Mesh));
        }
        flags.into_iter().collect()
    }

    /// The interface whose flag this is.
    #[inline]
    pub const fn device(self) -> DeviceId {
        match self {
            Self::Ipv4(device) | Self::Ipv6(device) => device,
        }
    }

    /// The sysctl key, such as `net.ipv6.conf.hpk-gw0.force_forwarding`.
    pub fn key(self) -> String {
        match self {
            Self::Ipv4(device) => format!("net.ipv4.conf.{}.forwarding", device.interface()),
            Self::Ipv6(device) => format!("net.ipv6.conf.{}.force_forwarding", device.interface()),
        }
    }

    /// A key that exists whenever the interface has IPv6 settings: a `force_forwarding` that is missing
    /// beside it is one the kernel does not have.
    fn ipv6_settings_key(self) -> String {
        format!("net.ipv6.conf.{}.disable_ipv6", self.device().interface())
    }
}

impl fmt::Display for ForwardFlag {
    /// Writes the sysctl key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

/// What became of one flag in an apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagChange {
    /// The flag was off and is on now: the first apply that wants it, the first one after its interface was
    /// created again, or the first one with the state's table in force after it was suspended.
    Set(ForwardFlag),
    /// The flag was on at an earlier apply of this run, was found off, and is on again: something reset it
    /// behind the agent (DESIGN.md section 6.7).
    Reset(ForwardFlag),
    /// A state of this run wanted the flag, the current one does not, and it was on and is off now.
    Cleared(ForwardFlag),
    /// The flag is still wanted, was on and is off now, because no table of the agent's is known to be in
    /// force: its forward chain decides what passes, and without it nothing would. It goes on again at the
    /// first apply that has the state's table in force.
    Suspended(ForwardFlag),
}

impl FlagChange {
    /// The flag that changed.
    #[inline]
    pub const fn flag(self) -> ForwardFlag {
        match self {
            Self::Set(flag) | Self::Reset(flag) | Self::Cleared(flag) | Self::Suspended(flag) => flag,
        }
    }
}

/// Why a forwarding flag could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum SysctlError {
    /// The flag's file could not be read.
    #[error(transparent)]
    Read(ProbeError),
    /// The flag's file does not exist: the interface has no IPv6 settings, as when IPv6 is off for the whole
    /// host, or the interface is gone.
    #[error("{path} does not exist")]
    Missing {
        /// The file.
        path: PathBuf,
    },
    /// The flag's file could not be written: a read-only `/proc/sys`, as in a container, or a process
    /// without `CAP_NET_ADMIN` in the network namespace.
    #[error("writing {path}")]
    Write {
        /// The file.
        path: PathBuf,
        /// What the system reported.
        #[source]
        source: io::Error,
    },
}

/// A forwarding flag that could not be brought to its value at the last apply that tried it. The next apply
/// tries again.
#[derive(Debug, thiserror::Error)]
#[error("forwarding flag {flag}")]
pub struct FlagFault {
    flag: ForwardFlag,
    #[source]
    error: SysctlError,
}

impl FlagFault {
    /// The flag.
    #[inline]
    pub const fn flag(&self) -> ForwardFlag {
        self.flag
    }

    /// Why it could not be read or written.
    #[inline]
    pub const fn error(&self) -> &SysctlError {
        &self.error
    }
}

/// What the host adapter keeps of the forwarding flags from one apply to the next, and what went wrong with
/// them: [`LinuxHost::forwarding`](crate::LinuxHost::forwarding). The module documentation has the rules.
///
/// [`Self::clear`], [`Self::set`] and [`Self::suspend`] read and write files under a [`Proc`] root and block
/// while they do; the agent runs them on a blocking thread.
#[derive(Debug, Default)]
pub struct Forwarding {
    /// The flags that a state of this run wanted and that have not been cleared since.
    kept: BTreeSet<ForwardFlag>,
    /// The flags seen on at the last apply that wanted them: one found off later was reset.
    on: BTreeSet<ForwardFlag>,
    refused: Option<ForwardFlag>,
    faults: BTreeMap<ForwardFlag, FlagFault>,
    resets: u64,
}

impl Forwarding {
    /// The flags that a state of this run wanted and that have not been cleared since: the ones
    /// [`Self::clear`] clears once no state wants them. They are on while the state's table is in force, and
    /// off while [`Self::suspend`] keeps them so.
    pub fn kept(&self) -> impl Iterator<Item = ForwardFlag> + '_ {
        self.kept.iter().copied()
    }

    /// The IPv6 flag the kernel lacks, if the last [`Self::set`] found one missing while its interface has
    /// IPv6 settings: the kernel is older than Linux 6.17, and no flag was written (DESIGN.md section 6.7).
    #[inline]
    pub fn refused(&self) -> Option<ForwardFlag> {
        self.refused
    }

    /// The flags that the last apply that tried them could not bring to their value, in the order of
    /// [`ForwardFlag`].
    pub fn faults(&self) -> impl Iterator<Item = &FlagFault> + '_ {
        self.faults.values()
    }

    /// How often [`Self::set`] found a flag reset behind the agent since this value was made, which is at
    /// the agent's start.
    #[inline]
    pub fn resets(&self) -> u64 {
        self.resets
    }

    /// Clears every kept flag that `wanted` lacks: a role that needed it went away. A flag that is off, or
    /// whose interface is gone, needs no write and is no longer kept. A flag that cannot be read or written
    /// stays kept, with its fault, and is tried again by the next call. Faults of flags that are neither
    /// wanted nor kept any more are dropped.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn clear(&mut self, proc: &Proc, wanted: &[ForwardFlag]) -> Vec<FlagChange> {
        let mut changes = Vec::new();
        let gone: Vec<ForwardFlag> = self
            .kept
            .iter()
            .copied()
            .filter(|flag| !wanted.contains(flag))
            .collect();
        for flag in gone {
            self.on.remove(&flag);
            let cleared = match read(proc, flag) {
                Ok(Flag::On) => write(proc, flag, false).map(|()| true),
                Ok(Flag::Off | Flag::Missing) => Ok(false),
                Err(error) => Err(error),
            };
            match cleared {
                Ok(written) => {
                    self.kept.remove(&flag);
                    self.faults.remove(&flag);
                    if written {
                        changes.push(FlagChange::Cleared(flag));
                    }
                }
                Err(error) => {
                    self.faults.insert(flag, FlagFault { flag, error });
                }
            }
        }
        let kept = &self.kept;
        self.faults
            .retain(|flag, _| wanted.contains(flag) || kept.contains(flag));
        changes
    }

    /// Sets every flag of `wanted` that is off, after reading all of them: if one of the IPv6 flags is
    /// missing while its interface has IPv6 settings, the kernel lacks `force_forwarding`, and no flag is
    /// written at all ([`Self::refused`]). Every wanted flag is kept from now on. A flag found off that an
    /// earlier call saw on counts as a reset. A flag that cannot be read or written is a fault, and the
    /// others are set all the same.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn set(&mut self, proc: &Proc, wanted: &[ForwardFlag]) -> Vec<FlagChange> {
        let mut changes = Vec::new();
        let reads: Vec<(ForwardFlag, Result<Flag, SysctlError>)> =
            wanted.iter().map(|flag| (*flag, read(proc, *flag))).collect();
        self.refused = reads.iter().find_map(|(flag, read)| match (flag, read) {
            (ForwardFlag::Ipv6(_), Ok(Flag::Missing)) => has_ipv6_settings(proc, *flag).then_some(*flag),
            _ => None,
        });
        if self.refused.is_some() {
            // The refusal says what is wrong with every one of them.
            for flag in wanted {
                self.faults.remove(flag);
            }
            return changes;
        }
        for (flag, read) in reads {
            self.kept.insert(flag);
            let outcome = match read {
                Ok(Flag::On) => {
                    self.on.insert(flag);
                    Ok(None)
                }
                Ok(Flag::Off) => {
                    let reset = self.on.remove(&flag);
                    if reset {
                        self.resets = self.resets.saturating_add(1);
                    }
                    match write(proc, flag, true) {
                        Ok(()) => {
                            self.on.insert(flag);
                            Ok(Some(if reset {
                                FlagChange::Reset(flag)
                            } else {
                                FlagChange::Set(flag)
                            }))
                        }
                        Err(error) => Err(error),
                    }
                }
                Ok(Flag::Missing) => {
                    self.on.remove(&flag);
                    Err(match sysctl_path(proc, flag) {
                        Ok(path) => SysctlError::Missing { path },
                        Err(error) => error,
                    })
                }
                Err(error) => {
                    self.on.remove(&flag);
                    Err(error)
                }
            };
            match outcome {
                Ok(change) => {
                    self.faults.remove(&flag);
                    changes.extend(change);
                }
                Err(error) => {
                    self.faults.insert(flag, FlagFault { flag, error });
                }
            }
        }
        changes
    }

    /// Turns off every kept flag that is on, because no table of the agent's is known to be in force, whose
    /// forward chain would decide what they let pass. They stay kept, and none counts as reset: the next
    /// [`Self::set`] sets them again ([`FlagChange::Set`]). A flag that cannot be read or written is a fault,
    /// and the others are turned off all the same. Nothing is written on a kernel that refuses the flags,
    /// since nothing is kept there.
    ///
    /// Blocking: it reads and writes files under `proc`.
    pub fn suspend(&mut self, proc: &Proc) -> Vec<FlagChange> {
        let mut changes = Vec::new();
        let kept: Vec<ForwardFlag> = self.kept.iter().copied().collect();
        for flag in kept {
            self.on.remove(&flag);
            let suspended = match read(proc, flag) {
                Ok(Flag::On) => write(proc, flag, false).map(|()| true),
                Ok(Flag::Off | Flag::Missing) => Ok(false),
                Err(error) => Err(error),
            };
            match suspended {
                Ok(written) => {
                    self.faults.remove(&flag);
                    if written {
                        changes.push(FlagChange::Suspended(flag));
                    }
                }
                Err(error) => {
                    self.faults.insert(flag, FlagFault { flag, error });
                }
            }
        }
        changes
    }

    /// Forgets that the flags of `device` were seen on: its interface was deleted and created again, and
    /// starts from the `default` flags, so one found off there is new, not reset.
    pub(crate) fn forget_on(&mut self, device: DeviceId) {
        self.on.retain(|flag| flag.device() != device);
    }

    /// The flags with a fault now, for the caller that logs the ones that are new.
    pub(crate) fn fault_flags(&self) -> BTreeSet<ForwardFlag> {
        self.faults.keys().copied().collect()
    }

    /// Whether it keeps nothing, knows of no fault and no refusal: a step that wants no flag has nothing to
    /// do then.
    pub(crate) fn is_idle(&self) -> bool {
        self.kept.is_empty() && self.faults.is_empty() && self.refused.is_none()
    }
}

/// The flag's file under `proc`.
fn sysctl_path(proc: &Proc, flag: ForwardFlag) -> Result<PathBuf, SysctlError> {
    proc.sysctl_path(&flag.key()).map_err(SysctlError::Read)
}

fn read(proc: &Proc, flag: ForwardFlag) -> Result<Flag, SysctlError> {
    proc.flag(&flag.key()).map_err(SysctlError::Read)
}

/// Whether the flag's interface has IPv6 settings, so that a missing `force_forwarding` is the kernel's.
fn has_ipv6_settings(proc: &Proc, flag: ForwardFlag) -> bool {
    matches!(proc.flag(&flag.ipv6_settings_key()), Ok(Flag::On | Flag::Off))
}

/// Writes the flag: `1` for on, `0` for off. The file must exist: a key that does not is never created.
fn write(proc: &Proc, flag: ForwardFlag, on: bool) -> Result<(), SysctlError> {
    let path = sysctl_path(proc, flag)?;
    let value: &[u8] = if on { b"1\n" } else { b"0\n" };
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .and_then(|mut file| file.write_all(value))
        .map_err(|source| SysctlError::Write { path, source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_are_the_interfaces_own_and_order_by_family_then_device() {
        let keys: Vec<String> = [
            ForwardFlag::Ipv6(DeviceId::Gateway),
            ForwardFlag::Ipv4(DeviceId::Gateway),
            ForwardFlag::Ipv6(DeviceId::Mesh),
            ForwardFlag::Ipv4(DeviceId::Mesh),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(ForwardFlag::key)
        .collect();
        assert_eq!(
            keys,
            [
                "net.ipv4.conf.hpk0.forwarding",
                "net.ipv4.conf.hpk-gw0.forwarding",
                "net.ipv6.conf.hpk0.force_forwarding",
                "net.ipv6.conf.hpk-gw0.force_forwarding",
            ]
        );
        assert_eq!(
            ForwardFlag::Ipv6(DeviceId::Gateway).ipv6_settings_key(),
            "net.ipv6.conf.hpk-gw0.disable_ipv6"
        );
        assert_eq!(
            ForwardFlag::Ipv4(DeviceId::Mesh).to_string(),
            "net.ipv4.conf.hpk0.forwarding"
        );
        assert_eq!(
            FlagChange::Reset(ForwardFlag::Ipv4(DeviceId::Gateway))
                .flag()
                .device(),
            DeviceId::Gateway
        );
    }
}
