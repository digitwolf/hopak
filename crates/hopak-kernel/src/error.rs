//! The errors of the kernel backend, and how they map onto the port's [`WgError`].

use std::error::Error;
use std::fmt;
use std::io;

use hopak_core::{DeviceId, WgError};
use hopak_proto::chain;
use netlink_packet_core::DecodeError;

use crate::genl::MAX_REQUEST_LEN;
use crate::link::MIN_MTU;

// Linux errno values the mapping onto `WgError` reads. They come from `asm-generic/errno-base.h`, which every
// Linux architecture shares.
/// Operation not permitted.
const EPERM: i32 = 1;
/// Resource temporarily unavailable.
const EAGAIN: i32 = 11;
/// Permission denied.
const EACCES: i32 = 13;
/// Device or resource busy.
const EBUSY: i32 = 16;
/// File exists.
pub(crate) const EEXIST: i32 = 17;
/// No such device.
const ENODEV: i32 = 19;
/// Invalid argument.
pub(crate) const EINVAL: i32 = 22;
/// No such file or directory: what the generic netlink controller answers for a family it does not know.
pub(crate) const ENOENT: i32 = 2;

/// What the backend asked of the kernel when a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Resolving the number of the WireGuard generic netlink family.
    ResolveFamily,
    /// Creating the WireGuard link.
    CreateLink,
    /// Setting the MTU of the link.
    SetMtu,
    /// Setting the private key and the listen port of the device.
    SetDevice,
    /// Reading the device and its peers.
    ReadDevice,
    /// Creating a peer.
    CreatePeer,
    /// Changing the preshared key, keepalive or allowed addresses of a peer.
    UpdatePeer,
    /// Setting the persistent keepalive of a peer.
    SetKeepalive,
    /// Writing the endpoint of a peer.
    SetEndpoint,
    /// Removing a peer.
    RemovePeer,
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ResolveFamily => "resolving the WireGuard netlink family",
            Self::CreateLink => "creating the WireGuard link",
            Self::SetMtu => "setting the MTU of the link",
            Self::SetDevice => "setting the private key and listen port",
            Self::ReadDevice => "reading the device",
            Self::CreatePeer => "creating a peer",
            Self::UpdatePeer => "updating a peer",
            Self::SetKeepalive => "setting the keepalive of a peer",
            Self::SetEndpoint => "writing the endpoint of a peer",
            Self::RemovePeer => "removing a peer",
        })
    }
}

/// Why the kernel backend could not do what it was asked.
///
/// It names the request and the cause and never holds a key: a request the kernel refused is reported by its
/// errno, not by the request's bytes. [`WgError`] takes it with `From`, which maps what the driver can act on
/// to `NoDevice`, `Permission` and `Busy` and renders the rest, with its cause chain, into `Other`.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// The device MTU of the spec is too small for WireGuard over IPv6.
    #[error("a device MTU of {got} is below the minimum of {min}", min = MIN_MTU)]
    Mtu {
        /// The MTU given.
        got: u32,
    },
    /// The spec handed to `configure` is for the other device.
    #[error("the backend of {backend} was given the spec of {spec}")]
    WrongDevice {
        /// The device this backend drives.
        backend: DeviceId,
        /// The device the spec names.
        spec: DeviceId,
    },
    /// A netlink socket could not be opened or set up.
    #[error("opening a netlink socket")]
    Socket {
        /// What the system call returned.
        source: io::Error,
    },
    /// Sending to or receiving from the kernel failed.
    #[error("{request}: talking to the kernel")]
    Io {
        /// The request.
        request: Request,
        /// What the system call returned.
        source: io::Error,
    },
    /// The kernel refused the request with an errno.
    #[error("{request}: refused by the kernel")]
    Refused {
        /// The request.
        request: Request,
        /// The errno, as an I/O error.
        source: io::Error,
    },
    /// The backend was opened outside a Tokio runtime.
    #[error("the kernel backend needs a Tokio runtime with I/O and time enabled")]
    NoRuntime,
    /// The kernel has no WireGuard family: the module is not loaded, so no WireGuard device exists.
    #[error("the kernel has no WireGuard netlink family")]
    NoFamily,
    /// The kernel did not finish answering in time.
    #[error("{request}: no complete answer within {timeout_ms} ms")]
    TimedOut {
        /// The request.
        request: Request,
        /// The limit, in milliseconds.
        timeout_ms: u64,
    },
    /// A request would be longer than one netlink message may be: a peer with too many allowed addresses.
    #[error("{request}: the message would be {len} bytes, above the limit of {max}", max = MAX_REQUEST_LEN)]
    TooLarge {
        /// The request.
        request: Request,
        /// The length of the message, in bytes.
        len: usize,
    },
    /// A reply of the kernel could not be parsed.
    #[error("{request}: parsing the kernel's reply")]
    Decode {
        /// The request.
        request: Request,
        /// What the parser said.
        source: DecodeError,
    },
    /// A reply of the kernel parsed but does not hold what it must.
    #[error("{request}: the kernel's reply {problem}")]
    Reply {
        /// The request.
        request: Request,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// Every read of the device was interrupted by a change to it.
    #[error("{request}: the device changed during each of {attempts} reads")]
    Interrupted {
        /// The request.
        request: Request,
        /// How many reads were tried.
        attempts: u32,
    },
    /// The route netlink connection failed for a reason other than an errno of the kernel.
    #[error("{request}: route netlink failed")]
    Link {
        /// The request.
        request: Request,
        /// What `rtnetlink` reported.
        source: Box<rtnetlink::Error>,
    },
}

impl KernelError {
    /// The errno behind the error, if the kernel or a system call gave one.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Socket { source } | Self::Io { source, .. } | Self::Refused { source, .. } => {
                source.raw_os_error()
            }
            Self::Mtu { .. }
            | Self::NoRuntime
            | Self::WrongDevice { .. }
            | Self::NoFamily
            | Self::TimedOut { .. }
            | Self::TooLarge { .. }
            | Self::Decode { .. }
            | Self::Reply { .. }
            | Self::Interrupted { .. }
            | Self::Link { .. } => None,
        }
    }
}

impl From<KernelError> for WgError {
    /// Maps what the driver can act on by kind, and renders everything else with its cause chain (DESIGN.md
    /// section 5.2).
    fn from(error: KernelError) -> Self {
        match (&error, error.errno()) {
            (KernelError::NoFamily, _) | (_, Some(ENODEV)) => Self::NoDevice,
            (_, Some(EPERM | EACCES)) => Self::Permission,
            (KernelError::TimedOut { .. } | KernelError::Interrupted { .. }, _)
            | (_, Some(EBUSY | EAGAIN)) => Self::Busy,
            (
                KernelError::Mtu { .. }
                | KernelError::WrongDevice { .. }
                | KernelError::Socket { .. }
                | KernelError::Io { .. }
                | KernelError::Refused { .. }
                | KernelError::NoRuntime
                | KernelError::TooLarge { .. }
                | KernelError::Decode { .. }
                | KernelError::Reply { .. }
                | KernelError::Link { .. },
                _,
            ) => Self::Other(chain(&error).to_string()),
        }
    }
}

const _: () = {
    const fn is_error<T: Error + Send + Sync + 'static>() {}
    is_error::<KernelError>();
    assert!(size_of::<KernelError>() <= 48, "keep the Err side small");
};

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(errno: i32) -> KernelError {
        KernelError::Refused {
            request: Request::UpdatePeer,
            source: io::Error::from_raw_os_error(errno),
        }
    }

    #[test]
    fn errnos_the_driver_acts_on_map_to_their_kinds() {
        assert_eq!(WgError::from(refused(ENODEV)), WgError::NoDevice);
        assert_eq!(WgError::from(refused(EPERM)), WgError::Permission);
        assert_eq!(WgError::from(refused(EACCES)), WgError::Permission);
        assert_eq!(WgError::from(refused(EBUSY)), WgError::Busy);
        assert_eq!(WgError::from(refused(EAGAIN)), WgError::Busy);
        assert_eq!(WgError::from(KernelError::NoFamily), WgError::NoDevice);
        let timed_out = KernelError::TimedOut {
            request: Request::ReadDevice,
            timeout_ms: 5000,
        };
        assert_eq!(WgError::from(timed_out), WgError::Busy);
    }

    #[test]
    fn anything_else_keeps_its_whole_chain() {
        let WgError::Other(text) = WgError::from(refused(EINVAL)) else {
            panic!("an invalid argument is no kind the driver acts on");
        };
        assert_eq!(
            text,
            format!(
                "updating a peer: refused by the kernel: {}",
                io::Error::from_raw_os_error(EINVAL)
            )
        );
    }
}
