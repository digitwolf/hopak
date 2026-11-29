//! The errors of this crate, one enum for each failure domain: the backend port, the netmap builder, IP
//! prefixes and candidate addresses.

use std::net::IpAddr;

use wgmesh_proto::{AddressError, CandidateClass, NodeId, Serial};

/// Why a WireGuard backend could not do what it was asked (DESIGN.md section 5.2).
///
/// It is the error of the [`WgBackend`](crate::WgBackend) port, owned by the port: the three kinds a
/// driver can act on, and one for everything else. A backend maps what it can to the first three by kind.
/// For the rest it renders the whole cause chain into [`Self::Other`], which is the one place in the
/// workspace where a cause becomes text: the port is shared by a netlink backend and a userspace engine,
/// whose error types have nothing in common.
///
/// A driver does not feed a failed operation back into the core: the next snapshot and the probe time-out
/// show it (section 12.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WgError {
    /// The device does not exist: the interface is gone, or the engine was stopped.
    #[error("the WireGuard device does not exist")]
    NoDevice,
    /// The process may not configure the device.
    #[error("not permitted to configure the WireGuard device")]
    Permission,
    /// The device cannot take the request now; the same request may succeed later.
    #[error("the WireGuard device is busy")]
    Busy,
    /// Anything else, as the rendered cause chain of the backend's own error.
    #[error("the WireGuard backend failed: {0}")]
    Other(String),
}

/// Why no netmap can be built for a node (DESIGN.md section 12.2).
///
/// A policy that cannot be used is no such reason: the netmap then enforces the policy without a rule
/// and says why ([`Netmap::policy`](crate::Netmap::policy)).
///
/// The driver acts on the two refusals about the node itself in opposite ways (section 12.2): after
/// [`Self::NotAMember`] it empties its devices, and after [`Self::Contested`] it keeps the netmap it last
/// applied, because the next serial may bring the node back as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NetmapError {
    /// The state holds no roster yet.
    #[error("no roster is held yet")]
    NoRoster,
    /// No roster held at the serial in force lists this node as a member: it was revoked or never
    /// confirmed.
    #[error("node {node} is no member in force of roster {serial}")]
    NotAMember {
        /// The node the netmap was asked for.
        node: NodeId,
        /// The serial of the roster in force.
        serial: Serial,
    },
    /// Rosters of the serial in force disagree about this node's own entry, and it is no host that stays
    /// a peer restricted to the control and sync ports (DESIGN.md section 3.2). The entry is withheld
    /// until the next serial settles it.
    #[error("the rosters of serial {serial} disagree about the entry of node {node}")]
    Contested {
        /// The node the netmap was asked for.
        node: NodeId,
        /// The serial of the roster in force.
        serial: Serial,
    },
    /// An entry of the roster has no address in the roster's own plan. A roster that `wgmesh-proto`
    /// validated holds no such entry, so this shows a defect, not a hostile roster.
    #[error("roster {serial} holds an entry without an address in its plan")]
    Address {
        /// The serial of the roster in force.
        serial: Serial,
        /// What the address plan refused.
        source: AddressError,
    },
}

/// Why an address and a length are no IP prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpNetError {
    /// The length is more than the address has bits.
    #[error("a prefix length of {got} is above {max}, the bits of the address")]
    PrefixLen {
        /// The length given.
        got: u8,
        /// The bits of an address of that family.
        max: u8,
    },
    /// The address has a bit set past the prefix length.
    #[error("{addr}/{prefix_len} has host bits set")]
    HostBits {
        /// The address given.
        addr: IpAddr,
        /// The length given.
        prefix_len: u8,
    },
}

/// Why a candidate address is dropped (DESIGN.md section 6.2, "Sanitisation").
///
/// It names the rule and not the address: whoever logs the refusal holds the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CandidateError {
    /// The port is 0.
    #[error("the candidate has port 0")]
    Port,
    /// The address is the unspecified one, `0.0.0.0` or `::`.
    #[error("the candidate is the unspecified address")]
    Unspecified,
    /// The address is a loopback address.
    #[error("the candidate is a loopback address")]
    Loopback,
    /// The address is a multicast address.
    #[error("the candidate is a multicast address")]
    Multicast,
    /// The address is the IPv4 broadcast address.
    #[error("the candidate is the broadcast address")]
    Broadcast,
    /// The address is link-local.
    #[error("the candidate is a link-local address")]
    LinkLocal,
    /// The address lies inside the mesh IPv4 prefix or the mesh ULA /48: an endpoint there would route
    /// WireGuard's own datagrams back into the tunnel.
    #[error("the candidate lies inside the mesh prefixes")]
    InsideMesh,
    /// The address is private, and private addresses are accepted as local candidates only.
    #[error("the candidate is a private address in the class {class}, and only a local one may be")]
    Private {
        /// The class the candidate came in.
        class: CandidateClass,
    },
}

const _: () = {
    const fn is_error<T: std::error::Error + Send + Sync + 'static>() {}
    is_error::<WgError>();
    is_error::<NetmapError>();
    is_error::<IpNetError>();
    is_error::<CandidateError>();
    // The sanitiser runs for every candidate of every offer, and the prefix check for every allowed
    // address a backend reads back.
    assert!(
        size_of::<CandidateError>() <= 2,
        "a candidate refusal is a reason and nothing more"
    );
    assert!(size_of::<IpNetError>() <= 24, "keep the Err side small");
    assert!(size_of::<NetmapError>() <= 48, "keep the Err side small");
};
