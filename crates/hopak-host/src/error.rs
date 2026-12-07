//! The errors of this crate, one enum for each failure domain: applying a host state over rtnetlink, running
//! `nft`, and reading what the doctor looks at.

use std::fmt;
use std::path::PathBuf;
use std::process::ExitStatus;

use hopak_core::{DeviceId, IpNet};

use crate::plan::InterfaceAddress;

/// The errno a kernel answers when a requested table, rule, or route entry does not exist.
pub(crate) const ENOENT: i32 = 2;
/// The errno a kernel answers when a route or rule being deleted is absent from the FIB.
pub(crate) const ESRCH: i32 = 3;
/// The errno a kernel answers when the interface does not exist.
pub(crate) const ENODEV: i32 = 19;
/// The errno a kernel answers when an object of that key exists already.
pub(crate) const EEXIST: i32 = 17;
/// The errno a kernel answers when IPv6 is disabled on the interface and an IPv6 address is added.
pub(crate) const EACCES: i32 = 13;
/// The errno a kernel answers when the process lacks `CAP_NET_ADMIN`.
pub(crate) const EPERM: i32 = 1;

/// Why the host could not be brought to a [`HostState`](crate::HostState).
///
/// A failed step leaves the host between the old state and the new one. Nothing is rolled back: the next
/// [`LinuxHost::apply`](crate::LinuxHost::apply) reads the host again and continues from what it finds, so
/// a retry of the same state finishes the work and a newer state replaces it.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The netlink socket could not be opened.
    #[error("opening a netlink socket")]
    Connect {
        /// The socket error.
        #[source]
        source: std::io::Error,
    },
    /// An interface the state names does not exist. The kernel backend creates the WireGuard devices; the
    /// host adapter only configures them.
    #[error("interface {device} does not exist")]
    LinkMissing {
        /// The device whose interface is missing.
        device: DeviceId,
    },
    /// IPv6 is disabled on the interface, so its IPv6 addresses cannot be added. The agent enables it
    /// through the interface's `disable_ipv6` sysctl (DESIGN.md section 7.1); `doctor` reports it.
    #[error("IPv6 is disabled on {device}")]
    Ipv6Disabled {
        /// The device whose interface has IPv6 disabled.
        device: DeviceId,
    },
    /// A route to the destination exists in the main table under another protocol than this agent's,
    /// so it is not this agent's to replace.
    #[error("a route to {dst} that is not hopak's is in the main table")]
    RouteTaken {
        /// The destination prefix.
        dst: IpNet,
    },
    /// The process may not change the host's network configuration: it lacks `CAP_NET_ADMIN`.
    #[error("{step}: not permitted")]
    Permission {
        /// What the adapter was doing.
        step: Step,
    },
    /// A netlink request failed.
    #[error("{step}")]
    Netlink {
        /// What the adapter was doing.
        step: Step,
        /// The kernel's answer, or why the request could not be made.
        #[source]
        source: NetlinkError,
    },
    /// The kernel did not answer a netlink request in time.
    #[error("{step}: no answer within {ms} ms", ms = crate::netlink::NETLINK_TIMEOUT.as_millis())]
    NetlinkTimeout {
        /// What the adapter was doing.
        step: Step,
    },
    /// The filter could not be replaced. The previous table stays in force: `nft -f` applies a file as one
    /// transaction.
    #[error("replacing table inet hopak")]
    Filter(#[from] NftError),
}

/// One step of [`LinuxHost::apply`](crate::LinuxHost::apply), for the error that names where it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Reading the interface of a device.
    ReadLink(DeviceId),
    /// Reading the host's interfaces, for the names and indexes of the uplinks (DESIGN.md section 9.2).
    ReadLinks,
    /// Bringing the interface of a device up.
    SetLink(DeviceId),
    /// Reading the addresses of the host's interfaces.
    ReadAddresses,
    /// Adding an address to the interface of a device.
    AddAddress(DeviceId, InterfaceAddress),
    /// Removing an address from the interface of a device.
    DeleteAddress(DeviceId, InterfaceAddress),
    /// Reading the routes of the main table.
    ReadRoutes,
    /// Adding a route.
    AddRoute(IpNet),
    /// Replacing a route of this agent whose attributes changed.
    ReplaceRoute(IpNet),
    /// Removing a route of this agent.
    DeleteRoute(IpNet),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadLink(device) => write!(f, "reading interface {device}"),
            Self::ReadLinks => f.write_str("reading the interfaces"),
            Self::SetLink(device) => write!(f, "bringing {device} up"),
            Self::ReadAddresses => f.write_str("reading the interface addresses"),
            Self::AddAddress(device, net) => write!(f, "adding address {net} to {device}"),
            Self::DeleteAddress(device, net) => write!(f, "removing address {net} from {device}"),
            Self::ReadRoutes => f.write_str("reading the routes of the main table"),
            Self::AddRoute(dst) => write!(f, "adding the route to {dst}"),
            Self::ReplaceRoute(dst) => write!(f, "replacing the route to {dst}"),
            Self::DeleteRoute(dst) => write!(f, "removing the route to {dst}"),
        }
    }
}

/// An error of the netlink library, with the kernel's errno where the kernel answered.
///
/// The library's own error type stays out of this crate's signatures; it is reachable as the source.
pub struct NetlinkError(Box<rtnetlink::Error>);

impl NetlinkError {
    pub(crate) fn new(error: rtnetlink::Error) -> Self {
        Self(Box::new(error))
    }

    pub(crate) fn from_errno(errno: i32) -> Self {
        let mut message = rtnetlink::packet_core::ErrorMessage::default();
        message.code = std::num::NonZeroI32::new(errno.saturating_neg());
        Self::new(rtnetlink::Error::NetlinkError(message))
    }

    /// The errno of the kernel's answer, positive, if the kernel refused the request.
    pub fn errno(&self) -> Option<i32> {
        match &*self.0 {
            rtnetlink::Error::NetlinkError(message) => message.code.map(|code| code.get().saturating_abs()),
            _ => None,
        }
    }
}

impl fmt::Debug for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.errno() {
            Some(errno) => write!(
                f,
                "the kernel refused the request with {}",
                std::io::Error::from_raw_os_error(errno)
            ),
            None => fmt::Display::fmt(&self.0, f),
        }
    }
}

impl std::error::Error for NetlinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// Why `nft` could not do what it was asked (DESIGN.md section 11.1).
#[derive(Debug, thiserror::Error)]
pub enum NftError {
    /// The program could not be started.
    #[error("starting {program}")]
    Spawn {
        /// The program that was run.
        program: PathBuf,
        /// The error of the spawn.
        #[source]
        source: std::io::Error,
    },
    /// The rules could not be handed to the program on its standard input, or its output not read.
    #[error("talking to {program}")]
    Pipe {
        /// The program that was run.
        program: PathBuf,
        /// The error of the pipe.
        #[source]
        source: std::io::Error,
    },
    /// The program did not finish in time and was killed.
    #[error("{program} did not finish within {ms} ms", ms = crate::nft::NFT_TIMEOUT.as_millis())]
    TimedOut {
        /// The program that was run.
        program: PathBuf,
    },
    /// The program refused the rules or the request. Its error output is kept, cut to 4 KiB: it names the
    /// line of the rule text it refused, which holds addresses and ports and nothing secret.
    #[error("{program} failed ({status}): {stderr}")]
    Failed {
        /// The program that was run.
        program: PathBuf,
        /// How it ended.
        status: ExitStatus,
        /// What it wrote to its standard error.
        stderr: String,
    },
    /// The program lacks the privilege it needs: `CAP_NET_ADMIN` in the network namespace.
    #[error("{program} is not permitted to read or change the ruleset")]
    Permission {
        /// The program that was run.
        program: PathBuf,
    },
}

/// Why `resolvectl` did not change what systemd-resolved does with a link (DESIGN.md section 7.4,
/// decision-log row 148).
#[derive(Debug, thiserror::Error)]
pub enum ResolvectlError {
    /// The program could not be started.
    #[error("starting {program}")]
    Spawn {
        /// The program that was run.
        program: PathBuf,
        /// The error of the spawn.
        #[source]
        source: std::io::Error,
    },
    /// The program's output could not be read.
    #[error("reading the output of {program}")]
    Pipe {
        /// The program that was run.
        program: PathBuf,
        /// The error of the pipe.
        #[source]
        source: std::io::Error,
    },
    /// The program did not finish in time and was killed.
    #[error(
        "{program} {command} did not finish within {ms} ms",
        ms = crate::resolved::RESOLVECTL_TIMEOUT.as_millis()
    )]
    TimedOut {
        /// The program that was run.
        program: PathBuf,
        /// The command it was given, such as `dns`.
        command: &'static str,
    },
    /// The program failed. Its error output is kept, cut to 1 KiB: systemd-resolved's or D-Bus's message,
    /// which names the link and nothing secret.
    #[error("{program} {command} {link} failed ({status}): {stderr}")]
    Failed {
        /// The program that was run.
        program: PathBuf,
        /// The command it was given.
        command: &'static str,
        /// The link it was given.
        link: String,
        /// How it ended.
        status: ExitStatus,
        /// What it wrote to its standard error.
        stderr: String,
    },
}

/// Why a value the doctor reads from the host could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    /// A file under `/proc` could not be read.
    #[error("reading {path}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The read error.
        #[source]
        source: std::io::Error,
    },
    /// A sysctl key is not one this crate reads: it names a path outside `/proc/sys`.
    #[error("{key:?} is no sysctl key")]
    Key {
        /// The key that was asked for.
        key: String,
    },
    /// A program the doctor runs could not be run.
    #[error("running {program}")]
    Run {
        /// The program.
        program: PathBuf,
        /// The error of the spawn or of the pipe.
        #[source]
        source: std::io::Error,
    },
    /// A program the doctor runs did not finish in time and was killed.
    #[error("{program} did not finish in time")]
    TimedOut {
        /// The program.
        program: PathBuf,
    },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<HostError>();
    is_error::<NftError>();
    is_error::<ResolvectlError>();
    is_error::<ProbeError>();
    assert!(size_of::<HostError>() <= 128, "keep the Err side small");
    assert!(size_of::<NftError>() <= 128, "keep the Err side small");
};

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn netlink_error_preserves_display_source_on_host_error_and_kernel_errno() {
        let wrapped = NetlinkError::new(rtnetlink::Error::RequestFailed);
        assert_eq!(wrapped.errno(), None);
        let host_err = HostError::Netlink {
            step: Step::ReadRoutes,
            source: wrapped,
        };
        let src = host_err
            .source()
            .expect("HostError::Netlink must expose NetlinkError as source");
        assert!(src.to_string().contains("netlink request failed"), "{src}");

        let errno_err = NetlinkError::from_errno(ENODEV);
        assert_eq!(errno_err.errno(), Some(ENODEV));
        assert!(errno_err.source().is_none());
    }
}
