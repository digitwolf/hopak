//! Endpoints as signed objects write them (DESIGN.md sections 6.2 and 13.2): `host:port`.
//!
//! ```text
//! endpoint = host ":" port
//! host     = IPv4 address | "[" IPv6 address "]" | DNS name
//! port     = 1 to 65535, in decimal without a sign or a leading zero
//! ```
//!
//! Like the mesh prefix, an endpoint has one spelling: an address is written as `Display` writes it (RFC
//! 5952 for IPv6), a name as a [`DnsName`]. IPv4-mapped IPv6 addresses do not travel (section 6.2). Whether
//! an address is usable is not judged here: a loopback or mesh address is dropped later by the sanitiser of
//! `hopak-core`, which owns that list.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use crate::error::SyntaxError;
use crate::names::DnsName;

/// The most endpoints one list may hold: the `static_endpoints` of a member, the `local_endpoints` of a node
/// record, the endpoints of a join token's introducer. It is the number of candidates a peer may have
/// (DESIGN.md section 6.2).
pub const MAX_ENDPOINTS: usize = 8;

/// The host of an [`Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// An address. An IPv6 address is never an IPv4-mapped one.
    Ip(IpAddr),
    /// A name, which the node resolves when its network changes and when the peer is stale.
    Name(DnsName),
}

/// Where a node can be reached from outside, as `host:port`: a static endpoint of a member, the endpoint
/// printed into spoke configurations, or the endpoint of a dial-out invite.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    host: Host,
    port: u16,
}

impl Endpoint {
    /// The host.
    #[inline]
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The UDP port, never 0.
    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The socket address, when the host is an address and needs no resolving.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self.host {
            Host::Ip(ip) => Some(SocketAddr::new(ip, self.port)),
            Host::Name(_) => None,
        }
    }
}

impl FromStr for Endpoint {
    type Err = SyntaxError;

    /// Reads `host:port`. Only the spelling that `Display` writes is accepted.
    fn from_str(text: &str) -> Result<Self, SyntaxError> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (address, port) = rest.rsplit_once("]:").ok_or(SyntaxError::NoPort)?;
            (Host::Ip(IpAddr::V6(ipv6(address)?)), port)
        } else {
            let (host, port) = text.rsplit_once(':').ok_or(SyntaxError::NoPort)?;
            (unbracketed_host(host)?, port)
        };
        Ok(Self {
            host,
            port: port_number(port)?,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}:{}", self.port),
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Name(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

/// Reads `address:port`, the form of a node's own interface addresses (`local_endpoints` of a node record
/// and the local endpoints of a join token). A name is not an address.
pub(crate) fn socket_addr(text: &str) -> Result<SocketAddr, SyntaxError> {
    text.parse::<Endpoint>()?
        .socket_addr()
        .ok_or(SyntaxError::Address)
}

/// Reads the text between the brackets of an IPv6 endpoint.
fn ipv6(text: &str) -> Result<Ipv6Addr, SyntaxError> {
    let address: Ipv6Addr = text.parse().map_err(|_syntax| SyntaxError::Address)?;
    // The parser also takes upper case, leading zeros and uncompressed runs of zeros.
    if address.to_ipv4_mapped().is_some() || address.to_string() != text {
        return Err(SyntaxError::Address);
    }
    Ok(address)
}

/// Reads a host that is not in brackets: an IPv4 address or a name.
fn unbracketed_host(text: &str) -> Result<Host, SyntaxError> {
    match text.parse::<DnsName>() {
        Ok(name) => Ok(Host::Name(name)),
        // What ends in a number is an IPv4 address or nothing; see `DnsName`.
        Err(SyntaxError::NumericLabel) => {
            let address: Ipv4Addr = text.parse().map_err(|_syntax| SyntaxError::Address)?;
            if address.to_string() == text {
                Ok(Host::Ip(IpAddr::V4(address)))
            } else {
                Err(SyntaxError::Address)
            }
        }
        Err(error) => Err(error),
    }
}

/// Reads a port: 1 to 65535 in its shortest decimal form.
fn port_number(text: &str) -> Result<u16, SyntaxError> {
    // `u16::from_str` alone would also take a sign and leading zeros.
    let shortest = !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit());
    text.parse::<u16>()
        .ok()
        .filter(|port| shortest && *port != 0)
        .ok_or(SyntaxError::Port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_is_a_number_from_1_to_65535_in_its_shortest_form() {
        assert_eq!(port_number("1"), Ok(1));
        assert_eq!(port_number("51820"), Ok(51_820));
        assert_eq!(port_number("65535"), Ok(u16::MAX));
        for text in [
            "",
            "0",
            "00",
            "080",
            "+80",
            "-1",
            "65536",
            "99999999999",
            "80 ",
            "8o",
        ] {
            assert_eq!(port_number(text), Err(SyntaxError::Port), "{text:?}");
        }
    }

    #[test]
    fn an_ipv6_address_has_one_spelling() {
        assert_eq!(
            ipv6("2001:db8::10"),
            Ok(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x10))
        );
        for text in [
            "2001:DB8::10",
            "2001:0db8::10",
            "2001:db8:0:0:0:0:0:10",
            "::ffff:192.0.2.1",
            "::ffff:c000:201",
            "fe80::1%1",
            "192.0.2.1",
            "",
        ] {
            assert_eq!(ipv6(text), Err(SyntaxError::Address), "{text:?}");
        }
    }
}
