//! Candidate sanitisation (DESIGN.md section 6.2): the one list of addresses that are never written as a
//! WireGuard endpoint, whoever named them.
//!
//! A candidate reaches a node from the signed roster (`static_endpoints`, a `dial_endpoint`), from a signed
//! node record (`local_endpoints`), from a peer's `PathOffer`, from a relay's `ProbeAck`, from a name the
//! host resolved, and from its own interfaces. A member may say false things about its own endpoints, and a
//! resolver may answer anything, so each address passes [`sanitise`] before it is used, the roster's
//! included.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use wgmesh_proto::{AddressPlan, CandidateClass};

use crate::error::CandidateError;

/// 100.64.0.0, the base of the shared address space of RFC 6598 (carrier-grade NAT).
const SHARED_SPACE: u32 = 0x6440_0000;
/// The /10 mask of that space.
const SHARED_SPACE_MASK: u32 = 0xFFC0_0000;

/// Judges one candidate address of a peer, and gives it back in the form it is compared and written in.
///
/// A candidate is dropped if it has port 0, is unspecified, loopback, multicast, broadcast or link-local,
/// or lies inside the mesh IPv4 prefix or the mesh ULA /48 of `plan`; the last rule is the design's only
/// protection against a session that routes into itself. A private address is accepted in the class
/// [`CandidateClass::Local`] only: an RFC 1918 address, one in the shared space 100.64.0.0/10, or an IPv6
/// unique local address. In any other class it is a mistake or a lie, since it names a host on the
/// receiver's own network.
///
/// An IPv4-mapped IPv6 address is judged, and returned, as the IPv4 address it stands for: addresses
/// travel and are compared unmapped.
///
/// Whether a local candidate is on-link, and whether an address is one of the node's own, are questions
/// about the node's interfaces and are not judged here. Relay handles are never candidates: they lie
/// inside the ULA and are refused like any other mesh address.
///
/// # Errors
///
/// The [`CandidateError`] of the first rule the address breaks, in the order above.
///
/// # Example
///
/// ```
/// use wgmesh_core::{CandidateError, sanitise};
/// use wgmesh_proto::{AddressPlan, CandidateClass, Mesh4, MeshId};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let plan = AddressPlan::new("100.80.7.0/24".parse::<Mesh4>()?, &MeshId::from_bytes([7; 32]));
/// let endpoint = "198.51.100.7:51821".parse()?;
/// assert_eq!(sanitise(plan, CandidateClass::Static, endpoint), Ok(endpoint));
/// // A mesh address as an endpoint would send the tunnel into itself.
/// let inside = "100.80.7.3:51821".parse()?;
/// assert_eq!(sanitise(plan, CandidateClass::Static, inside), Err(CandidateError::InsideMesh));
/// # Ok(())
/// # }
/// ```
pub fn sanitise(
    plan: AddressPlan,
    class: CandidateClass,
    addr: SocketAddr,
) -> Result<SocketAddr, CandidateError> {
    let ip = addr.ip().to_canonical();
    if addr.port() == 0 {
        return Err(CandidateError::Port);
    }
    if ip.is_unspecified() {
        return Err(CandidateError::Unspecified);
    }
    if ip.is_loopback() {
        return Err(CandidateError::Loopback);
    }
    if ip.is_multicast() {
        return Err(CandidateError::Multicast);
    }
    let (broadcast, link_local, private) = match ip {
        IpAddr::V4(ip) => (
            ip.is_broadcast(),
            ip.is_link_local(),
            ip.is_private() || is_shared(ip),
        ),
        IpAddr::V6(ip) => (false, ip.is_unicast_link_local(), ip.is_unique_local()),
    };
    if broadcast {
        return Err(CandidateError::Broadcast);
    }
    if link_local {
        return Err(CandidateError::LinkLocal);
    }
    if plan.contains(ip) {
        return Err(CandidateError::InsideMesh);
    }
    let private_allowed = match class {
        CandidateClass::Local => true,
        CandidateClass::Static
        | CandidateClass::Portmapped
        | CandidateClass::Global
        | CandidateClass::Reflexive => false,
    };
    if private && !private_allowed {
        return Err(CandidateError::Private { class });
    }
    Ok(SocketAddr::new(ip, addr.port()))
}

/// Whether an address lies in the shared address space 100.64.0.0/10.
fn is_shared(ip: Ipv4Addr) -> bool {
    u32::from(ip) & SHARED_SPACE_MASK == SHARED_SPACE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_space_is_100_64_slash_10() {
        for inside in ["100.64.0.0", "100.80.7.3", "100.127.255.255"] {
            assert!(is_shared(inside.parse().expect("a test address")), "{inside}");
        }
        for outside in ["100.63.255.255", "100.128.0.0", "10.0.0.1", "198.51.100.1"] {
            assert!(!is_shared(outside.parse().expect("a test address")), "{outside}");
        }
    }
}
