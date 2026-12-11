//! The wg-quick text of a stock WireGuard app spoke, as the hub prints it (DESIGN.md section 9.1, rendered
//! by `bin/hopak/src/stock.rs`), parsed strictly.
//!
//! The text holds the spoke's private key and its preshared key. Both are decoded straight into buffers
//! that wipe themselves, no value is ever copied into an error, and `Debug` prints neither key. The parser
//! borrows the text and makes no copy of it; the caller owns the text and wipes it.
//!
//! Accepted, case-insensitively as wg-quick does: `[Interface]` with `PrivateKey` (optional: a key made in
//! the app leaves it out), `Address`, `DNS` and `MTU`; `[Peer]` with `PublicKey`, `PresharedKey`,
//! `Endpoint`, `AllowedIPs` and `PersistentKeepalive`. `#` starts a comment, blank lines are skipped. Every
//! other key and section is an error that names it, because a stock text never carries one and a silently
//! dropped key would change what the tunnel does.
//!
//! A text has one of two forms (DESIGN.md section 9.1 and decision-log rows 128 and 138):
//!
//! - **Mesh only**, the form of every device without the internet exit. `AllowedIPs` lies inside the mesh
//!   ranges (DESIGN.md section 7.1): IPv4 inside the shared space `100.64.0.0/10`, where `mesh4` lives, and
//!   IPv6 inside the unique local `fc00::/7`, where the ULA lives. There is no `DNS` line. Swift routes these
//!   prefixes into the tunnel, and the hub's gateway forwards only the mesh for such a device, so a wider
//!   prefix (a default route, or one split in halves such as `0.0.0.0/1, 128.0.0.0/1`) would send the
//!   phone's other traffic into a tunnel that drops it, and a resolver would take its lookups there too.
//! - **Full tunnel**, the form of a device with the internet exit. `AllowedIPs` also holds `0.0.0.0/0` and
//!   `::/0`, both: the hub forwards the device's IPv4 to the internet and refuses its IPv6 at once, and a
//!   default route for IPv4 alone would let IPv6 leave past the tunnel. `[Interface]` holds `DNS` with 1 to
//!   [`MAX_DNS`] IPv4 addresses (comma-separated, the key may repeat), because every lookup then goes
//!   through the gateway, which carries IPv4 only and blocks the private resolver of the network the phone
//!   is on. `Address` holds an IPv4 and an IPv6 address: iOS installs a family's routes only beside an
//!   address of that family, so a default route without one would be dropped and that family would leave
//!   past the tunnel. Prefixes split in halves stay refused: only the two default routes make a full tunnel.
//!
//! The parser judges the form once it has read the whole text, because `DNS` comes before `AllowedIPs`.
//! A refusal keeps the shape it had before full tunnels existed: a `DNS` line in a text without a default
//! route is an unsupported key at its line, and a default route without its other family is a prefix
//! outside the mesh ranges at its line. A full tunnel without `DNS` is [`ConfigError::FullTunnelWithoutDns`],
//! and one without an address of each family is [`ConfigError::FullTunnelWithoutBothFamilies`]. These four
//! come before the checks for a missing section or key.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::{Zeroize as _, Zeroizing};

/// The longest configuration text accepted, in bytes. The stock text is about 400 bytes.
pub const MAX_CONFIG_LEN: usize = 4096;

/// The MTU when the text gives none, and the smallest accepted (DESIGN.md sections 5.6 and 13.2).
pub const DEFAULT_MTU: u16 = 1280;

/// The largest accepted MTU (DESIGN.md section 5.6).
pub const MAX_MTU: u16 = 1420;

/// At most this many prefixes in `Address`.
const MAX_ADDRESSES: usize = 4;

/// At most this many prefixes in `AllowedIPs`.
const MAX_ALLOWED_IPS: usize = 16;

/// At most this many addresses in `DNS`, across all its lines; the command line prints 1 to 4 (DESIGN.md
/// section 9.1).
pub const MAX_DNS: usize = 4;

/// Why a prefix of `AllowedIPs` is refused, and why a default route without its other family is.
const OUTSIDE_MESH: &str = "not inside 100.64.0.0/10 or fc00::/7";

/// The IPv4 range every `AllowedIPs` prefix must lie in: the shared address space that holds `mesh4`.
const MESH_RANGE_V4: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

/// The IPv6 range every `AllowedIPs` prefix must lie in: unique local addresses, which hold the mesh's ULA.
const MESH_RANGE_V6: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);

/// The two sections of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// `[Interface]`: the spoke itself.
    Interface,
    /// `[Peer]`: the gateway.
    Peer,
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Section::Interface => "Interface",
            Section::Peer => "Peer",
        })
    }
}

/// The keys the parser knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `[Interface] PrivateKey`.
    PrivateKey,
    /// `[Interface] Address`.
    Address,
    /// `[Interface] MTU`.
    Mtu,
    /// `[Interface] DNS`, in a full-tunnel text only.
    Dns,
    /// `[Peer] PublicKey`.
    PublicKey,
    /// `[Peer] PresharedKey`.
    PresharedKey,
    /// `[Peer] Endpoint`.
    Endpoint,
    /// `[Peer] AllowedIPs`.
    AllowedIps,
    /// `[Peer] PersistentKeepalive`.
    PersistentKeepalive,
    /// `[Interface] # Hopak-QuicSeed = <base64>` (32-byte independent ML-DSA identity seed).
    HopakQuicSeed,
    /// `[Peer] # Hopak-GatewaySpki = <base64>` (32-byte SHA-256 commitment to gateway ML-DSA SPKI).
    HopakGatewaySpki,
}

impl Key {
    /// The key's name as wg-quick writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Key::PrivateKey => "PrivateKey",
            Key::Address => "Address",
            Key::Mtu => "MTU",
            Key::Dns => "DNS",
            Key::PublicKey => "PublicKey",
            Key::PresharedKey => "PresharedKey",
            Key::Endpoint => "Endpoint",
            Key::AllowedIps => "AllowedIPs",
            Key::PersistentKeepalive => "PersistentKeepalive",
            Key::HopakQuicSeed => "Hopak-QuicSeed",
            Key::HopakGatewaySpki => "Hopak-GatewaySpki",
        }
    }

    fn lookup(section: Section, name: &str) -> Option<Key> {
        let keys: &[Key] = match section {
            Section::Interface => &[Key::PrivateKey, Key::Address, Key::Dns, Key::Mtu],
            Section::Peer => &[
                Key::PublicKey,
                Key::PresharedKey,
                Key::Endpoint,
                Key::AllowedIps,
                Key::PersistentKeepalive,
            ],
        };
        keys.iter()
            .copied()
            .find(|key| key.name().eq_ignore_ascii_case(name))
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The name of a rejected key, when it is one of wg-quick's own keys that a spoke text never carries.
/// Anything else is reported without its name: the text is hostile until checked, and a line such as a
/// pasted key that ends in `=` would otherwise put most of a secret into the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name(Option<&'static str>);

impl Name {
    /// wg-quick and `wg setconf` keys that are valid elsewhere but not where a spoke text has them. `DNS`
    /// is one of the parser's keys in `[Interface]`; it stays here for `[Peer]`, and for a text without a
    /// default route, where it is refused under this name (see the module documentation).
    const KNOWN: [&'static str; 10] = [
        "DNS",
        "ListenPort",
        "FwMark",
        "Table",
        "PreUp",
        "PostUp",
        "PreDown",
        "PostDown",
        "SaveConfig",
        "Interface",
    ];

    fn of(raw: &str) -> Name {
        Name(
            Name::KNOWN
                .iter()
                .copied()
                .find(|known| known.eq_ignore_ascii_case(raw)),
        )
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.unwrap_or("(not shown)"))
    }
}

/// Why a configuration text was rejected. No variant carries a value from the text: every value may be a
/// secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The text is longer than [`MAX_CONFIG_LEN`].
    #[error("the configuration is longer than {MAX_CONFIG_LEN} bytes")]
    TooLong,
    /// A key line before the first section header.
    #[error("line {line}: a key outside [Interface] and [Peer]")]
    OutsideSection {
        /// The 1-based line number.
        line: usize,
    },
    /// A section other than `[Interface]` and `[Peer]`. Its name is not shown, for the reason given at
    /// [`Name`].
    #[error("line {line}: unknown section")]
    UnknownSection {
        /// The 1-based line number.
        line: usize,
    },
    /// A second `[Interface]` or `[Peer]`; a spoke has exactly one of each.
    #[error("line {line}: a second [{section}] section")]
    DuplicateSection {
        /// The 1-based line number.
        line: usize,
        /// The repeated section.
        section: Section,
    },
    /// A line that is neither a section header nor `Key = value`.
    #[error("line {line}: expected `Key = value` or a section header")]
    Syntax {
        /// The 1-based line number.
        line: usize,
    },
    /// A key this parser does not accept in this section; also `DNS` in a text without a default route.
    #[error("line {line}: unsupported key {name} in [{section}]")]
    UnknownKey {
        /// The 1-based line number.
        line: usize,
        /// The section the key is in.
        section: Section,
        /// The key's name, if it is one of wg-quick's.
        name: Name,
    },
    /// A single-valued key given twice.
    #[error("line {line}: {key} is given twice")]
    DuplicateKey {
        /// The 1-based line number.
        line: usize,
        /// The repeated key.
        key: Key,
    },
    /// A value that does not parse or is out of range; also a default route of `AllowedIPs` without the
    /// other family's, at its line.
    #[error("line {line}: invalid {key}: {reason}")]
    InvalidValue {
        /// The 1-based line number.
        line: usize,
        /// The key whose value is wrong.
        key: Key,
        /// What is wrong, without the value.
        reason: &'static str,
    },
    /// `AllowedIPs` holds `0.0.0.0/0` and `::/0`, and the text has no `DNS`: every lookup would go to the
    /// resolver of the network the phone is on, which the gateway does not forward to.
    #[error("line {line}: AllowedIPs 0.0.0.0/0 and ::/0 need a DNS line in [Interface]")]
    FullTunnelWithoutDns {
        /// The 1-based line of the first default route.
        line: usize,
    },
    /// `AllowedIPs` holds `0.0.0.0/0` and `::/0`, and `Address` lacks an IPv4 or an IPv6 address: iOS
    /// installs a family's routes only beside an address of that family, so that family's default route
    /// would be dropped and its traffic would leave past the tunnel.
    #[error("line {line}: AllowedIPs 0.0.0.0/0 and ::/0 need an IPv4 and an IPv6 address in Address")]
    FullTunnelWithoutBothFamilies {
        /// The 1-based line of the first default route.
        line: usize,
    },
    /// A required section is missing.
    #[error("missing [{0}] section")]
    MissingSection(Section),
    /// A required key is missing.
    #[error("missing {0}")]
    MissingKey(Key),
}

/// A WireGuard public key: 32 bytes, printed as padded base64.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Wraps 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> PublicKey {
        PublicKey(bytes)
    }

    /// The key's bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

/// A secret of 32 bytes (the private key or the preshared key). It wipes itself on drop, cannot be copied
/// or compared, and its `Debug` prints nothing of the value: DESIGN.md decision row 96 rules out even a
/// fingerprint of the preshared key in a log line.
///
/// The bytes live on the heap, so the value is a pointer: moving a `SecretKey` (into the parser's draft, into
/// the finished configuration, out of `parse`) copies the pointer, and the one copy of the bytes is the one
/// that `Drop` wipes. Bytes stored inline would leave an unwiped copy behind at every move.
pub struct SecretKey(Box<[u8; 32]>);

impl SecretKey {
    /// A key of zeros, filled in place by the decoder.
    fn zeroed() -> SecretKey {
        SecretKey(Box::new([0; 32]))
    }

    /// Takes 32 secret bytes; the caller wipes its own copy.
    pub fn from_bytes(bytes: &[u8; 32]) -> SecretKey {
        let mut key = SecretKey::zeroed();
        key.0.copy_from_slice(bytes);
        key
    }

    /// The secret's bytes, for handing to GotaTun.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// An address with a prefix length, as in `Address` and `AllowedIPs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// The address.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Parses `addr/prefix`, or a bare address as a host prefix. With `network`, host bits must be zero.
    fn parse(text: &str, network: bool) -> Result<Cidr, &'static str> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| "not an IP address")?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| "prefix length out of range")?
            }
            Some(_) => return Err("not a prefix length"),
        };
        if prefix > max {
            return Err("prefix length out of range");
        }
        if network && !host_bits_zero(addr, prefix) {
            return Err("host bits set");
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn host_bits_zero(addr: IpAddr, prefix: u8) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let host = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
            u32::from(a) & host == 0
        }
        IpAddr::V6(a) => {
            let host = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
            u128::from(a) & host == 0
        }
    }
}

/// The host half of `Endpoint`: a literal address or a DNS name for Swift to resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// An IPv4 or IPv6 literal (an IPv4-mapped IPv6 literal is stored as IPv4).
    Ip(IpAddr),
    /// A DNS name, letters, digits, `-` and `.` only.
    Name(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Ip(ip) => write!(f, "{ip}"),
            Host::Name(name) => f.write_str(name),
        }
    }
}

/// `Endpoint = host:port`. The engine itself takes an already-resolved socket address: Swift resolves the
/// name through `getaddrinfo` so that NAT64 synthesis applies (DESIGN.md section 6.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSpec {
    host: Host,
    port: u16,
}

impl EndpointSpec {
    /// The host.
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The UDP port, never 0.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Parses `a.b.c.d:port`, `[v6]:port` or `name:port`.
    pub fn parse(text: &str) -> Result<EndpointSpec, &'static str> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (v6, port) = rest.split_once("]:").ok_or("expected [IPv6]:port")?;
            let v6: Ipv6Addr = v6.parse().map_err(|_| "not an IPv6 address")?;
            (Host::Ip(canonical_ip(IpAddr::V6(v6))), port)
        } else {
            let (host, port) = text.rsplit_once(':').ok_or("expected host:port")?;
            if host.contains(':') {
                return Err("an IPv6 address needs brackets");
            }
            let host = match host.parse::<Ipv4Addr>() {
                Ok(v4) => Host::Ip(IpAddr::V4(v4)),
                Err(_) if is_dns_name(host) => Host::Name(host.to_owned()),
                Err(_) => return Err("not an IP address or a DNS name"),
            };
            (host, port)
        };
        let port = parse_port(port)?;
        Ok(EndpointSpec { host, port })
    }
}

fn parse_port(text: &str) -> Result<u16, &'static str> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("not a port number");
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err("port must be 1 to 65535"),
        Ok(port) => Ok(port),
    }
}

/// A decimal `u16` written with ASCII digits only. `u16::from_str` also takes a leading `+`, which no other
/// number in the text may carry.
fn parse_digits(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Whether `name` is a DNS name: labels of letters, digits and `-`, and a last label that is not all digits.
/// An all-digit last label makes a legacy numeric address (`1.2.3` or `3232235777`), which `getaddrinfo`
/// on the phone turns into an IPv4 address that the summary would have reported as a name.
fn is_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let numeric_tail = name
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()));
    !name.is_empty()
        && name.len() <= 253
        && !numeric_tail
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// An IPv4-mapped IPv6 address as plain IPv4, the one form used for comparison (DESIGN.md section 5.3).
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// A parsed spoke configuration.
pub struct SpokeConfig {
    private_key: Option<SecretKey>,
    quic_seed: Option<SecretKey>,
    addresses: Vec<Cidr>,
    dns: Vec<Ipv4Addr>,
    mtu: u16,
    peer_public_key: PublicKey,
    preshared_key: Option<SecretKey>,
    gateway_spki: Option<[u8; 32]>,
    endpoint: Option<EndpointSpec>,
    allowed_ips: Vec<Cidr>,
    persistent_keepalive: Option<u16>,
}

impl SpokeConfig {
    /// The spoke's private key; `None` when the key was made in the app and the text leaves it out.
    pub fn private_key(&self) -> Option<&SecretKey> {
        self.private_key.as_ref()
    }

    /// Optional independent 32-byte post-quantum QUIC `ML-DSA` identity seed from `# Hopak-QuicSeed`.
    pub fn quic_seed(&self) -> Option<&SecretKey> {
        self.quic_seed.as_ref()
    }

    /// Optional 32-byte gateway `hpk-gw0` X.509 `ML-DSA` SPKI commitment from `# Hopak-GatewaySpki`.
    pub const fn gateway_spki(&self) -> Option<&[u8; 32]> {
        self.gateway_spki.as_ref()
    }

    /// The spoke's tunnel addresses (`/32` and `/128` in a stock text).
    pub fn addresses(&self) -> &[Cidr] {
        &self.addresses
    }

    /// The resolvers of a full tunnel, 1 to [`MAX_DNS`] in the order of the text; empty for a mesh-only
    /// text.
    pub fn dns(&self) -> &[Ipv4Addr] {
        &self.dns
    }

    /// Whether the text is a full tunnel: `AllowedIPs` holds `0.0.0.0/0` and `::/0`, and [`Self::dns`] is
    /// not empty. Otherwise every prefix lies inside the mesh ranges.
    pub fn full_tunnel(&self) -> bool {
        self.allowed_ips.iter().copied().any(is_default_route)
    }

    /// The tunnel MTU.
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// The gateway's public key.
    pub const fn peer_public_key(&self) -> PublicKey {
        self.peer_public_key
    }

    /// The preshared key, if the text has one.
    pub fn preshared_key(&self) -> Option<&SecretKey> {
        self.preshared_key.as_ref()
    }

    /// Where the gateway listens, unresolved.
    pub fn endpoint(&self) -> Option<&EndpointSpec> {
        self.endpoint.as_ref()
    }

    /// The prefixes routed into the tunnel, in the order of the text: mesh4 and the ULA app prefix, and in
    /// a full tunnel `0.0.0.0/0` and `::/0`.
    pub fn allowed_ips(&self) -> &[Cidr] {
        &self.allowed_ips
    }

    /// The keepalive interval in seconds; `None` when absent, 0 or `off`.
    pub const fn persistent_keepalive(&self) -> Option<u16> {
        self.persistent_keepalive
    }
}

impl fmt::Debug for SpokeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The secrets' own Debug prints nothing of them; spelling the fields out keeps it that way if a
        // field is added.
        f.debug_struct("SpokeConfig")
            .field("private_key", &self.private_key)
            .field("quic_seed", &self.quic_seed)
            .field("addresses", &self.addresses)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("peer_public_key", &self.peer_public_key)
            .field("preshared_key", &self.preshared_key)
            .field("has_gateway_spki", &self.gateway_spki.is_some())
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

/// Decodes a padded 44-character base64 key into `out`; false when `value` is not one. The intermediate
/// buffer wipes itself, so a secret key leaves no copy behind but `out`.
fn decode_key(value: &str, out: &mut [u8; 32]) -> bool {
    if value.len() != 44 || !value.ends_with('=') {
        return false;
    }
    // base64 asks for room for its estimate (33 bytes for 44 characters) even though the key is 32.
    let mut buf = Zeroizing::new([0_u8; 33]);
    let decoded = STANDARD.decode_slice(value.as_bytes(), buf.as_mut_slice());
    match (decoded, buf.get(..32)) {
        (Ok(32), Some(key)) => {
            out.copy_from_slice(key);
            true
        }
        _ => false,
    }
}

/// Whether the network `cidr` lies inside the mesh range of its family (see the module documentation).
fn in_mesh_range(cidr: Cidr) -> bool {
    match cidr.addr {
        IpAddr::V4(addr) => {
            let (base, len) = MESH_RANGE_V4;
            let mask = u32::MAX.checked_shl(u32::from(32 - len)).unwrap_or(0);
            cidr.prefix >= len && u32::from(addr) & mask == u32::from(base)
        }
        IpAddr::V6(addr) => {
            let (base, len) = MESH_RANGE_V6;
            let mask = u128::MAX.checked_shl(u32::from(128 - len)).unwrap_or(0);
            cidr.prefix >= len && u128::from(addr) & mask == u128::from(base)
        }
    }
}

/// Whether `cidr` is `0.0.0.0/0` or `::/0`.
fn is_default_route(cidr: Cidr) -> bool {
    cidr.prefix == 0 && cidr.addr.is_unspecified()
}

fn parse_list(
    line: usize,
    key: Key,
    value: &str,
    network: bool,
    max: usize,
    into: &mut Vec<Cidr>,
) -> Result<(), ConfigError> {
    let invalid = |reason| ConfigError::InvalidValue { line, key, reason };
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err(invalid("empty entry"));
        }
        let cidr = Cidr::parse(item, network).map_err(invalid)?;
        // Only the mesh prefixes are routed into a spoke's tunnel, and the two default routes of a full
        // tunnel, whose pairing `Draft::finish` checks (DESIGN.md section 9.1).
        if network && !in_mesh_range(cidr) && !is_default_route(cidr) {
            return Err(invalid(OUTSIDE_MESH));
        }
        if into.len() >= max {
            return Err(invalid("too many entries"));
        }
        into.push(cidr);
    }
    Ok(())
}

/// `DNS`: IPv4 literals only. A name or a search domain, which wg-quick also takes here, is refused, as is
/// an IPv6 resolver: the exit carries IPv4 only (DESIGN.md section 9.1).
fn parse_dns(line: usize, value: &str, into: &mut Vec<Ipv4Addr>) -> Result<(), ConfigError> {
    let invalid = |reason| ConfigError::InvalidValue {
        line,
        key: Key::Dns,
        reason,
    };
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err(invalid("empty entry"));
        }
        let addr = match item.parse::<Ipv4Addr>() {
            Ok(addr) => addr,
            Err(_) if item.parse::<Ipv6Addr>().is_ok() => {
                return Err(invalid("an IPv6 resolver, and the exit carries IPv4 only"));
            }
            Err(_) => return Err(invalid("not an IPv4 address")),
        };
        if into.len() >= MAX_DNS {
            return Err(invalid("too many entries"));
        }
        into.push(addr);
    }
    Ok(())
}

/// What the parser has seen so far.
#[derive(Default)]
struct Draft {
    interface_seen: bool,
    peer_seen: bool,
    private_key: Option<SecretKey>,
    quic_seed: Option<SecretKey>,
    addresses: Vec<Cidr>,
    dns: Vec<Ipv4Addr>,
    // The first `DNS` line, and the first lines with `0.0.0.0/0` and `::/0`: the form of the text is judged
    // in `finish`, and a refusal names one of these lines.
    dns_line: Option<usize>,
    default_v4_line: Option<usize>,
    default_v6_line: Option<usize>,
    mtu: Option<u16>,
    peer_public_key: Option<PublicKey>,
    preshared_key: Option<SecretKey>,
    gateway_spki: Option<[u8; 32]>,
    endpoint: Option<EndpointSpec>,
    allowed_ips: Vec<Cidr>,
    persistent_keepalive: Option<u16>,
    // Set by an explicit `off` or 0 too, so that a second line is still a duplicate.
    keepalive_seen: bool,
}

impl Draft {
    fn set(&mut self, line: usize, key: Key, value: &str) -> Result<(), ConfigError> {
        let invalid = |reason| ConfigError::InvalidValue { line, key, reason };
        let duplicate = ConfigError::DuplicateKey { line, key };
        match key {
            Key::PrivateKey | Key::PresharedKey | Key::HopakQuicSeed => {
                let slot = match key {
                    Key::PrivateKey => &mut self.private_key,
                    Key::PresharedKey => &mut self.preshared_key,
                    _ => &mut self.quic_seed,
                };
                if slot.is_some() {
                    return Err(duplicate);
                }
                // Decoded straight into the key's own heap buffer: no other copy of the secret is made.
                let mut secret = SecretKey::zeroed();
                if !decode_key(value, &mut secret.0) {
                    return Err(invalid("not 32 bytes of padded base64"));
                }
                *slot = Some(secret);
            }
            Key::HopakGatewaySpki => {
                if self.gateway_spki.is_some() {
                    return Err(duplicate);
                }
                let mut bytes = [0_u8; 32];
                if !decode_key(value, &mut bytes) {
                    return Err(invalid("not 32 bytes of padded base64"));
                }
                self.gateway_spki = Some(bytes);
            }
            Key::PublicKey => {
                if self.peer_public_key.is_some() {
                    return Err(duplicate);
                }
                let mut bytes = [0; 32];
                if !decode_key(value, &mut bytes) {
                    return Err(invalid("not 32 bytes of padded base64"));
                }
                self.peer_public_key = Some(PublicKey(bytes));
            }
            Key::Address => parse_list(line, key, value, false, MAX_ADDRESSES, &mut self.addresses)?,
            Key::AllowedIps => {
                let before = self.allowed_ips.len();
                parse_list(line, key, value, true, MAX_ALLOWED_IPS, &mut self.allowed_ips)?;
                for cidr in self.allowed_ips.iter().skip(before) {
                    if is_default_route(*cidr) {
                        let first = if cidr.addr.is_ipv4() {
                            &mut self.default_v4_line
                        } else {
                            &mut self.default_v6_line
                        };
                        first.get_or_insert(line);
                    }
                }
            }
            Key::Dns => {
                parse_dns(line, value, &mut self.dns)?;
                self.dns_line.get_or_insert(line);
            }
            Key::Mtu => {
                if self.mtu.is_some() {
                    return Err(duplicate);
                }
                let mtu = parse_digits(value)
                    .filter(|mtu| (DEFAULT_MTU..=MAX_MTU).contains(mtu))
                    .ok_or_else(|| invalid("MTU must be 1280 to 1420"))?;
                self.mtu = Some(mtu);
            }
            Key::Endpoint => {
                if self.endpoint.is_some() {
                    return Err(duplicate);
                }
                self.endpoint = Some(EndpointSpec::parse(value).map_err(invalid)?);
            }
            Key::PersistentKeepalive => {
                if self.keepalive_seen {
                    return Err(duplicate);
                }
                let seconds = if value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    parse_digits(value).ok_or_else(|| invalid("not a number of seconds from 0 to 65535"))?
                };
                self.keepalive_seen = true;
                self.persistent_keepalive = (seconds != 0).then_some(seconds);
            }
        }
        Ok(())
    }

    /// Judges the form of the text (see the module documentation), then checks what is missing.
    fn finish(self) -> Result<SpokeConfig, ConfigError> {
        // The form first: these refusals name a line, as every refusal made while reading does, and a `DNS`
        // line in a mesh-only text was refused where it stood before full tunnels existed (rows 128 and 138).
        match (self.default_v4_line, self.default_v6_line, self.dns_line) {
            (None, None, None) => {}
            (Some(v4), Some(v6), Some(_)) => {
                // Judged on the family as parsed: an IPv4-mapped address is IPv6 to iOS as well.
                let has = |ipv6: bool| self.addresses.iter().any(|cidr| cidr.addr.is_ipv6() == ipv6);
                if !(has(false) && has(true)) {
                    return Err(ConfigError::FullTunnelWithoutBothFamilies { line: v4.min(v6) });
                }
            }
            (None, None, Some(line)) => {
                return Err(ConfigError::UnknownKey {
                    line,
                    section: Section::Interface,
                    name: Name(Some(Key::Dns.name())),
                });
            }
            (Some(line), None, _) | (None, Some(line), _) => {
                return Err(ConfigError::InvalidValue {
                    line,
                    key: Key::AllowedIps,
                    reason: OUTSIDE_MESH,
                });
            }
            (Some(v4), Some(v6), None) => {
                return Err(ConfigError::FullTunnelWithoutDns { line: v4.min(v6) });
            }
        }
        if !self.interface_seen {
            return Err(ConfigError::MissingSection(Section::Interface));
        }
        if !self.peer_seen {
            return Err(ConfigError::MissingSection(Section::Peer));
        }
        let peer_public_key = self
            .peer_public_key
            .ok_or(ConfigError::MissingKey(Key::PublicKey))?;
        if self.addresses.is_empty() {
            return Err(ConfigError::MissingKey(Key::Address));
        }
        if self.allowed_ips.is_empty() {
            return Err(ConfigError::MissingKey(Key::AllowedIps));
        }
        Ok(SpokeConfig {
            private_key: self.private_key,
            quic_seed: self.quic_seed,
            addresses: self.addresses,
            dns: self.dns,
            mtu: self.mtu.unwrap_or(DEFAULT_MTU),
            peer_public_key,
            preshared_key: self.preshared_key,
            gateway_spki: self.gateway_spki,
            endpoint: self.endpoint,
            allowed_ips: self.allowed_ips,
            persistent_keepalive: self.persistent_keepalive,
        })
    }

    /// Parses optional Hopak PQC comment directives (`# Hopak-QuicSeed = ...`, `# Hopak-GatewaySpki = ...`)
    /// while ignoring ordinary `#` comments (preserving stock WireGuard app compatibility).
    fn parse_hopak_comment(
        &mut self,
        line: usize,
        section: Option<Section>,
        comment: &str,
    ) -> Result<(), ConfigError> {
        let trimmed = comment.trim();
        let Some((name, value)) = trimmed.split_once('=') else {
            return Ok(());
        };
        let (name, value) = (name.trim(), value.trim());
        let key = if name.eq_ignore_ascii_case("Hopak-QuicSeed") {
            Key::HopakQuicSeed
        } else if name.eq_ignore_ascii_case("Hopak-GatewaySpki") {
            Key::HopakGatewaySpki
        } else {
            return Ok(());
        };
        let expected_section = match key {
            Key::HopakQuicSeed => Section::Interface,
            Key::HopakGatewaySpki => Section::Peer,
            _ => return Ok(()),
        };
        let section = section.ok_or(ConfigError::OutsideSection { line })?;
        if section != expected_section {
            return Err(ConfigError::UnknownKey {
                line,
                section,
                name: Name(Some(key.name())),
            });
        }
        self.set(line, key, value)
    }
}

/// Parses the wg-quick text of a spoke from a mutable UTF-8 byte buffer and unconditionally wipes
/// `buf` before returning (both on `Ok` and on `Err`), so raw `PrivateKey` / `PresharedKey` base64 text
/// never lingers in caller memory.
pub fn parse_and_zeroize(buf: &mut [u8]) -> Result<SpokeConfig, ConfigError> {
    struct WipeOnDrop<'a>(&'a mut [u8]);
    impl Drop for WipeOnDrop<'_> {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }
    let guard = WipeOnDrop(buf);
    let text = std::str::from_utf8(guard.0).map_err(|_| ConfigError::Syntax { line: 1 })?;
    parse(text)
}

/// Parses the wg-quick text of a spoke.
pub fn parse(text: &str) -> Result<SpokeConfig, ConfigError> {
    if text.len() > MAX_CONFIG_LEN {
        return Err(ConfigError::TooLong);
    }
    let mut draft = Draft::default();
    let mut section = None;
    for (index, raw) in text.lines().enumerate() {
        let line = index.saturating_add(1);
        // wg-quick strips everything from `#`; base64 and addresses never contain one. Full-line
        // `# Hopak-QuicSeed = ...` and `# Hopak-GatewaySpki = ...` directives carry PQC X.509 identity
        // material for Hopak clients while remaining inert comments for the stock WireGuard app.
        let (before_hash, comment) = raw.split_once('#').map_or((raw, None), |(b, c)| (b, Some(c)));
        let content = before_hash.trim();
        if content.is_empty() {
            if let Some(comment) = comment {
                draft.parse_hopak_comment(line, section, comment)?;
            }
            continue;
        }
        if let Some(header) = content.strip_prefix('[') {
            let name = header
                .strip_suffix(']')
                .ok_or(ConfigError::Syntax { line })?
                .trim();
            let (next, seen) = if name.eq_ignore_ascii_case("Interface") {
                (Section::Interface, &mut draft.interface_seen)
            } else if name.eq_ignore_ascii_case("Peer") {
                (Section::Peer, &mut draft.peer_seen)
            } else {
                return Err(ConfigError::UnknownSection { line });
            };
            if *seen {
                return Err(ConfigError::DuplicateSection { line, section: next });
            }
            *seen = true;
            section = Some(next);
            continue;
        }
        let (name, value) = content.split_once('=').ok_or(ConfigError::Syntax { line })?;
        let (name, value) = (name.trim(), value.trim());
        let section = section.ok_or(ConfigError::OutsideSection { line })?;
        let key = Key::lookup(section, name).ok_or_else(|| ConfigError::UnknownKey {
            line,
            section,
            name: Name::of(name),
        })?;
        draft.set(line, key, value)?;
    }
    draft.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text that `bin/hopak/src/stock.rs`'s own test renders, line for line.
    const STOCK: &str = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64
PersistentKeepalive = 25
";

    /// The full-tunnel form of the same device, in the layout DESIGN.md section 9.1 gives the text that
    /// `hopak admin device add --exit --dns` prints: `DNS` after `Address`, the mesh prefixes first in
    /// `AllowedIPs`.
    const STOCK_EXIT: &str = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
DNS = 198.51.100.53
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";

    fn with_line(old: &str, new: &str) -> String {
        assert!(STOCK.contains(old), "{old}");
        STOCK.replacen(old, new, 1)
    }

    fn exit_with_line(old: &str, new: &str) -> String {
        assert!(STOCK_EXIT.contains(old), "{old}");
        STOCK_EXIT.replacen(old, new, 1)
    }

    const EXIT_ALLOWED: &str = "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0";

    #[test]
    fn the_stock_text_parses_to_its_values() {
        let config = parse(STOCK).unwrap();
        assert_eq!(config.private_key().unwrap().expose(), &[0; 32]);
        assert_eq!(config.preshared_key().unwrap().expose(), &[0xFF; 32]);
        let expected_key: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(config.peer_public_key().as_bytes(), &expected_key);
        let addresses: Vec<String> = config.addresses().iter().map(ToString::to_string).collect();
        assert_eq!(addresses, ["100.80.7.20/32", "fdf8:261a:56bb::14/128"]);
        let allowed: Vec<String> = config.allowed_ips().iter().map(ToString::to_string).collect();
        assert_eq!(allowed, ["100.80.7.0/24", "fdf8:261a:56bb::/64"]);
        assert_eq!(config.mtu(), 1280);
        let endpoint = config.endpoint().unwrap();
        assert_eq!(endpoint.host(), &Host::Name("home.example.net".into()));
        assert_eq!(endpoint.port(), 51820);
        assert_eq!(config.persistent_keepalive(), Some(25));
    }

    #[test]
    fn a_key_made_in_the_app_leaves_the_private_key_out() {
        let text = with_line("PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "");
        let config = parse(&text).unwrap();
        assert!(config.private_key().is_none());
    }

    #[test]
    fn debug_prints_no_secret() {
        let config = parse(STOCK).unwrap();
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            "{debug}"
        );
        assert!(!debug.contains("//////////"), "{debug}");
        assert!(!debug.contains("255"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        // The public key is not a secret and helps when reading a log.
        assert!(
            debug.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
            "{debug}"
        );
    }

    #[test]
    fn comments_blank_lines_case_and_crlf_are_tolerated() {
        let text = "# exported from the hub\r\n\r\n[interface]\r\nprivatekey = \
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= # inline\r\naddress=100.80.7.20/32\r\n\
                    Address = fdf8:261a:56bb::14/128\r\n  [PEER]  \r\npublickey = \
                    AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\r\nendpoint = 192.0.2.1:51820\r\n\
                    allowedips = 100.80.7.0/24\r\nALLOWEDIPS = fdf8:261a:56bb::/48\r\n";
        let config = parse(text).unwrap();
        assert_eq!(config.addresses().len(), 2);
        assert_eq!(config.allowed_ips().len(), 2);
        assert_eq!(config.mtu(), DEFAULT_MTU);
        assert!(config.preshared_key().is_none());
        assert_eq!(config.persistent_keepalive(), None);
        assert_eq!(
            config.endpoint().unwrap().host(),
            &Host::Ip("192.0.2.1".parse().unwrap())
        );
    }

    #[test]
    fn endpoints_in_all_three_forms() {
        let v6 = EndpointSpec::parse("[2001:db8::1]:51820").unwrap();
        assert_eq!(v6.host(), &Host::Ip("2001:db8::1".parse().unwrap()));
        let mapped = EndpointSpec::parse("[::ffff:192.0.2.7]:1").unwrap();
        assert_eq!(mapped.host(), &Host::Ip("192.0.2.7".parse().unwrap()));
        let name = EndpointSpec::parse("hub-1.example.org.:65535").unwrap();
        assert_eq!(name.host(), &Host::Name("hub-1.example.org.".into()));
        for bad in [
            "2001:db8::1:51820",
            "[2001:db8::1]51820",
            "example.net:0",
            "example.net:65536",
            "example.net",
            "exa mple.net:1",
            "-x.example.net:1",
            ":51820",
            "example.net:+1",
        ] {
            assert!(EndpointSpec::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_keys_and_sections_are_named_but_values_never_are() {
        let err = parse(&with_line("MTU = 1280", "DNS = 100.80.7.1")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "line 4: unsupported key DNS in [Interface]",
            "a stock text never sets DNS (DESIGN.md section 7.4)"
        );
        let err = parse(&with_line("[Peer]", "[Peer2]")).unwrap_err();
        assert_eq!(err, ConfigError::UnknownSection { line: 6 });
        // A key from the other section is unknown here.
        let err = parse(&with_line("MTU = 1280", "Endpoint = 192.0.2.1:1")).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::UnknownKey {
                    section: Section::Interface,
                    ..
                }
            ),
            "{err}"
        );
        // A pasted key ends in `=`, so it reads as a key name; none of it may reach the message.
        let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let err = parse(&with_line("MTU = 1280", secret)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "line 4: unsupported key (not shown) in [Interface]"
        );
        let err = parse(&with_line("MTU = 1280", "AAAAAAAAAAAAAAAA")).unwrap_err();
        assert_eq!(err, ConfigError::Syntax { line: 4 });
        let err = parse(&with_line(
            "[Peer]",
            "[AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]",
        ))
        .unwrap_err();
        assert_eq!(err.to_string(), "line 6: unknown section");
        // A bad key value never appears in the message.
        let bad = "PresharedKey = //////////////////////////////////////////9=";
        let err = parse(&with_line(
            "PresharedKey = //////////////////////////////////////////8=",
            bad,
        ))
        .unwrap_err();
        assert!(!err.to_string().contains("////"), "{err}");
        assert!(
            matches!(
                err,
                ConfigError::InvalidValue {
                    key: Key::PresharedKey,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn structural_errors() {
        assert_eq!(
            parse(&"#".repeat(MAX_CONFIG_LEN + 1)).unwrap_err(),
            ConfigError::TooLong
        );
        assert_eq!(
            parse("MTU = 1280\n").unwrap_err(),
            ConfigError::OutsideSection { line: 1 }
        );
        assert_eq!(
            parse(&format!("{STOCK}[Peer]\n")).unwrap_err(),
            ConfigError::DuplicateSection {
                line: 12,
                section: Section::Peer
            }
        );
        assert_eq!(
            parse(&with_line("MTU = 1280", "MTU = 1280\nMTU = 1280")).unwrap_err(),
            ConfigError::DuplicateKey {
                line: 5,
                key: Key::Mtu
            }
        );
        assert_eq!(
            parse(&with_line(
                "PersistentKeepalive = 25",
                "PersistentKeepalive = off\nPersistentKeepalive = 0"
            ))
            .unwrap_err(),
            ConfigError::DuplicateKey {
                line: 12,
                key: Key::PersistentKeepalive
            }
        );
        let peer_start = STOCK.find("[Peer]").unwrap();
        assert_eq!(
            parse(STOCK.get(..peer_start).unwrap()).unwrap_err(),
            ConfigError::MissingSection(Section::Peer)
        );
        assert_eq!(
            parse(&with_line(
                "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
                ""
            ))
            .unwrap_err(),
            ConfigError::MissingKey(Key::PublicKey)
        );
        assert_eq!(
            parse(&with_line("[Interface]", "[Interface")).unwrap_err(),
            ConfigError::Syntax { line: 1 }
        );
    }

    /// Regression (review of the spoke engine): only a prefix of 0 was refused, so a full tunnel split in
    /// halves passed and Swift routed all the phone's traffic into a gateway that forwards only the mesh.
    #[test]
    fn allowed_ips_stay_inside_the_mesh_ranges() {
        let allowed = "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64";
        for outside in [
            "0.0.0.0/1, 128.0.0.0/1",
            "::/1, 8000::/1",
            "0.0.0.0/0",
            "::/0",
            "100.0.0.0/9",
            "100.128.0.0/24",
            "10.0.0.0/8",
            "192.168.1.0/24",
            "fc00::/6",
            "2001:db8::/32",
            "fe80::/64",
        ] {
            let err = parse(&with_line(allowed, &format!("AllowedIPs = {outside}"))).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidValue {
                        key: Key::AllowedIps,
                        reason: "not inside 100.64.0.0/10 or fc00::/7",
                        ..
                    }
                ),
                "{outside}: {err}"
            );
        }
        for inside in [
            "100.64.0.0/10",
            "100.80.0.0/16",
            "100.127.255.255/32",
            "fc00::/7",
            "fd5e:1c2b:3a49::/48",
            "fdf8:261a:56bb::14/128",
        ] {
            let text = with_line(allowed, &format!("AllowedIPs = {inside}"));
            assert!(parse(&text).is_ok(), "{inside}");
        }
    }

    /// Regression (review): the keys were stored inline, so every move of a `SecretKey` left its bytes behind
    /// unwiped. On the heap, a move copies a pointer.
    #[test]
    fn a_secret_key_is_a_pointer() {
        assert_eq!(size_of::<SecretKey>(), size_of::<usize>());
        let key = SecretKey::from_bytes(&[7; 32]);
        assert_eq!(key.expose(), &[7; 32]);
    }

    #[test]
    fn values_out_of_range() {
        let cases = [
            ("MTU = 1280", "MTU = 1500"),
            ("MTU = 1280", "MTU = 1279"),
            ("MTU = 1280", "MTU = -1"),
            (
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                "AllowedIPs = 0.0.0.0/0",
            ),
            (
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                "AllowedIPs = ::/0",
            ),
            (
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                "AllowedIPs = 100.80.7.1/24",
            ),
            (
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                "AllowedIPs = 100.80.7.0/33",
            ),
            (
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                "AllowedIPs = 100.80.7.0/24,",
            ),
            (
                "Address = 100.80.7.20/32, fdf8:261a:56bb::14/128",
                "Address = 100.80.7.20/x",
            ),
            ("PersistentKeepalive = 25", "PersistentKeepalive = 65536"),
            // u16::from_str takes a leading `+`; the parser does not.
            ("PersistentKeepalive = 25", "PersistentKeepalive = +25"),
            ("MTU = 1280", "MTU = +1280"),
            // Legacy numeric forms that getaddrinfo would read as IPv4 addresses, not names.
            ("Endpoint = home.example.net:51820", "Endpoint = 1.2.3:51820"),
            ("Endpoint = home.example.net:51820", "Endpoint = 3232235777:51820"),
            (
                "Endpoint = home.example.net:51820",
                "Endpoint = home.example.net:0",
            ),
            (
                "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            ),
            (
                "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh==",
            ),
        ];
        for (old, new) in cases {
            let err = parse(&with_line(old, new)).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidValue { .. }), "{new}: {err}");
        }
        let many = vec!["100.80.7.0/24"; MAX_ALLOWED_IPS + 1].join(", ");
        let err = parse(&with_line(
            "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
            &format!("AllowedIPs = {many}"),
        ))
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::InvalidValue {
                    reason: "too many entries",
                    ..
                }
            ),
            "{err}"
        );
    }

    /// The form of a parsed text, checked without the parser's own range helpers: both default routes or
    /// neither, DNS exactly with them and at most [`MAX_DNS`], an address of each family with them, every
    /// other prefix inside the mesh ranges.
    fn assert_form(config: &SpokeConfig) {
        let default = |v4: bool| {
            config
                .allowed_ips()
                .iter()
                .any(|c| c.prefix() == 0 && c.addr().is_ipv4() == v4)
        };
        let (v4, v6) = (default(true), default(false));
        assert_eq!(v4, v6, "{config:?}");
        assert_eq!(config.full_tunnel(), v4, "{config:?}");
        assert_eq!(config.full_tunnel(), !config.dns().is_empty(), "{config:?}");
        assert!(config.dns().len() <= MAX_DNS, "{config:?}");
        if config.full_tunnel() {
            for (ipv4, family) in [(true, "IPv4"), (false, "IPv6")] {
                let has = config.addresses().iter().any(|c| c.addr().is_ipv4() == ipv4);
                assert!(has, "a full tunnel without an {family} address: {config:?}");
            }
        }
        for cidr in config.allowed_ips() {
            let fits = match cidr.addr() {
                IpAddr::V4(a) => {
                    (cidr.prefix() >= 10 && u32::from(a) & 0xFFC0_0000 == 0x6440_0000)
                        || (cidr.prefix() == 0 && a == Ipv4Addr::UNSPECIFIED)
                }
                IpAddr::V6(a) => {
                    (cidr.prefix() >= 7 && a.octets()[0] & 0xFE == 0xFC)
                        || (cidr.prefix() == 0 && a == Ipv6Addr::UNSPECIFIED)
                }
            };
            assert!(fits, "{cidr} in {config:?}");
        }
    }

    #[test]
    fn the_full_tunnel_text_parses_to_its_values() {
        let config = parse(STOCK_EXIT).unwrap();
        assert!(config.full_tunnel());
        assert_eq!(config.dns(), [Ipv4Addr::new(198, 51, 100, 53)]);
        let allowed: Vec<String> = config.allowed_ips().iter().map(ToString::to_string).collect();
        assert_eq!(
            allowed,
            ["100.80.7.0/24", "fdf8:261a:56bb::/64", "0.0.0.0/0", "::/0"]
        );
        assert_eq!(config.mtu(), 1280);
        assert_eq!(config.persistent_keepalive(), Some(25));
        assert_form(&config);
        let debug = format!("{config:?}");
        assert!(debug.contains("dns: [198.51.100.53]"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        // The mesh-only text is not a full tunnel and has no resolver.
        let mesh = parse(STOCK).unwrap();
        assert!(!mesh.full_tunnel());
        assert_eq!(mesh.dns(), Vec::<Ipv4Addr>::new());
        assert_form(&mesh);
    }

    /// Every combination of the three lines that make a full tunnel, with the default routes on one line or
    /// on two: only all three or none parse, and each other combination is refused as the module documents.
    #[test]
    fn every_combination_of_the_default_routes_and_dns() {
        let mesh = "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64";
        for bits in 0_u8..8 {
            let (v4, v6, dns) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            for same_line in [false, true] {
                let mut allowed = String::from(mesh);
                match (v4, v6, same_line) {
                    (true, true, true) => allowed.push_str(", 0.0.0.0/0, ::/0"),
                    (true, true, false) => allowed.push_str("\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0"),
                    (true, false, _) => allowed.push_str("\nAllowedIPs = 0.0.0.0/0"),
                    (false, true, _) => allowed.push_str("\nAllowedIPs = ::/0"),
                    (false, false, _) => {}
                }
                let mut text = with_line(mesh, &allowed);
                if dns {
                    text = text.replacen("MTU = 1280", "MTU = 1280\nDNS = 198.51.100.53", 1);
                }
                let case = format!("v4 {v4}, v6 {v6}, dns {dns}, one line {same_line}");
                let result = parse(&text);
                match (v4, v6, dns) {
                    (false, false, false) | (true, true, true) => {
                        let config = result.unwrap();
                        assert_eq!(config.full_tunnel(), dns, "{case}");
                        assert_form(&config);
                    }
                    (false, false, true) => assert_eq!(
                        result.unwrap_err().to_string(),
                        "line 5: unsupported key DNS in [Interface]",
                        "{case}"
                    ),
                    (true, false, _) | (false, true, _) => {
                        let err = result.unwrap_err();
                        assert!(
                            matches!(
                                err,
                                ConfigError::InvalidValue {
                                    line: 11 | 12,
                                    key: Key::AllowedIps,
                                    reason: OUTSIDE_MESH,
                                }
                            ),
                            "{case}: {err}"
                        );
                    }
                    (true, true, false) => {
                        let err = result.unwrap_err();
                        let line = if same_line { 10 } else { 11 };
                        assert_eq!(err, ConfigError::FullTunnelWithoutDns { line }, "{case}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_lone_default_route_is_refused_with_or_without_dns() {
        for lone in ["0.0.0.0/0", "::/0"] {
            let text = exit_with_line(
                EXIT_ALLOWED,
                &format!("AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, {lone}"),
            );
            assert_eq!(
                parse(&text).unwrap_err().to_string(),
                "line 11: invalid AllowedIPs: not inside 100.64.0.0/10 or fc00::/7",
                "{lone} beside DNS would leave the other family outside the tunnel"
            );
            let text = with_line(
                "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64",
                &format!("AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, {lone}"),
            );
            assert_eq!(
                parse(&text).unwrap_err().to_string(),
                "line 10: invalid AllowedIPs: not inside 100.64.0.0/10 or fc00::/7",
                "{lone}"
            );
        }
        // Only the two default routes make a full tunnel: halves, a wider IPv6 half or host bits do not.
        for (extra, reason) in [
            ("0.0.0.0/1, 128.0.0.0/1", OUTSIDE_MESH),
            ("::/1, 8000::/1", OUTSIDE_MESH),
            ("0.0.0.1/0", "host bits set"),
            ("::1/0", "host bits set"),
        ] {
            let text = exit_with_line(EXIT_ALLOWED, &format!("{EXIT_ALLOWED}, {extra}"));
            let err = parse(&text).unwrap_err();
            assert_eq!(
                err,
                ConfigError::InvalidValue {
                    line: 11,
                    key: Key::AllowedIps,
                    reason
                },
                "{extra}"
            );
        }
    }

    #[test]
    fn dns_without_a_default_route_is_refused_before_anything_is_missing() {
        // Before full tunnels existed this was refused at its line, ahead of a missing [Peer]; it still is.
        assert_eq!(
            parse("[Interface]\nDNS = 198.51.100.53\n").unwrap_err(),
            ConfigError::UnknownKey {
                line: 2,
                section: Section::Interface,
                name: Name(Some("DNS")),
            }
        );
        // In [Peer], DNS is not a key at all.
        let text = exit_with_line("PersistentKeepalive = 25", "DNS = 198.51.100.53");
        assert_eq!(
            parse(&text).unwrap_err().to_string(),
            "line 12: unsupported key DNS in [Peer]"
        );
    }

    #[test]
    fn a_full_tunnel_without_dns_is_refused() {
        let text = exit_with_line("DNS = 198.51.100.53\n", "");
        let err = parse(&text).unwrap_err();
        assert_eq!(err, ConfigError::FullTunnelWithoutDns { line: 10 });
        assert_eq!(
            err.to_string(),
            "line 10: AllowedIPs 0.0.0.0/0 and ::/0 need a DNS line in [Interface]"
        );
    }

    /// Regression (review of row 138): a full tunnel with an IPv4 address alone parsed, and iOS, which
    /// installs a family's routes only beside an address of that family, dropped `::/0`, so the device's
    /// IPv6 left past the tunnel while the app said all traffic went through the hub.
    #[test]
    fn a_full_tunnel_needs_an_address_of_each_family() {
        let both = "Address = 100.80.7.20/32, fdf8:261a:56bb::14/128";
        for one in [
            "Address = 100.80.7.20/32",
            "Address = fdf8:261a:56bb::14/128",
            "Address = 100.80.7.20/32, 100.80.7.21/32",
            "Address = fdf8:261a:56bb::14/128\nAddress = fdf8:261a:56bb::15/128",
            // The parser keeps an IPv4-mapped address as IPv6, as iOS reads it.
            "Address = ::ffff:100.80.7.20/128",
        ] {
            let err = parse(&exit_with_line(both, one)).unwrap_err();
            let line = 11 + one.matches('\n').count();
            assert_eq!(err, ConfigError::FullTunnelWithoutBothFamilies { line }, "{one}");
            assert_eq!(
                err.to_string(),
                format!(
                    "line {line}: AllowedIPs 0.0.0.0/0 and ::/0 need an IPv4 and an IPv6 address in Address"
                ),
                "{one}"
            );
        }
        // The first default route is named when they are on two lines.
        let text = exit_with_line(both, "Address = 100.80.7.20/32").replacen(
            EXIT_ALLOWED,
            "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64\nAllowedIPs = ::/0\nAllowedIPs = 0.0.0.0/0",
            1,
        );
        assert_eq!(
            parse(&text).unwrap_err(),
            ConfigError::FullTunnelWithoutBothFamilies { line: 12 }
        );
        // Like the other refusals of the form, it comes before a missing key: Address itself, or another.
        let text = exit_with_line(&format!("{both}\n"), "");
        assert_eq!(
            parse(&text).unwrap_err(),
            ConfigError::FullTunnelWithoutBothFamilies { line: 10 }
        );
        let text = exit_with_line(both, "Address = 100.80.7.20/32").replacen(
            "PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "",
            1,
        );
        assert_eq!(
            parse(&text).unwrap_err(),
            ConfigError::FullTunnelWithoutBothFamilies { line: 10 }
        );
        // An address of each family, on one line or two, in either order, is a full tunnel.
        for each in [
            "Address = fdf8:261a:56bb::14/128, 100.80.7.20/32",
            "Address = 100.80.7.20/32\nAddress = fdf8:261a:56bb::14/128",
            "Address = 100.80.7.20/32, ::ffff:100.80.7.21/128",
        ] {
            let config = parse(&exit_with_line(both, each)).unwrap();
            assert!(config.full_tunnel(), "{each}");
            assert_form(&config);
        }
        // A mesh-only text may still have one family: no default route can be dropped.
        let config = parse(&with_line(both, "Address = 100.80.7.20/32")).unwrap();
        assert!(!config.full_tunnel());
        assert_form(&config);
    }

    #[test]
    fn dns_takes_one_to_four_ipv4_addresses_and_never_echoes_a_value() {
        let dns = "DNS = 198.51.100.53";
        let invalid = |new: &str| parse(&exit_with_line(dns, new)).unwrap_err();
        for ipv6 in [
            "DNS = 2001:db8::53",
            "DNS = 198.51.100.53, 2001:db8::53",
            "DNS = ::ffff:198.51.100.53",
        ] {
            assert_eq!(
                invalid(ipv6).to_string(),
                "line 4: invalid DNS: an IPv6 resolver, and the exit carries IPv4 only",
                "{ipv6}"
            );
        }
        // A name, a search domain or a malformed address: refused without the value.
        for bad in [
            "DNS = resolver.example.net",
            "DNS = 198.51.100.53, example.net",
            "DNS = 198.51.100.053",
            "DNS = 198.51.100",
            "DNS = 198.51.100.53/32",
        ] {
            let err = invalid(bad);
            assert_eq!(
                err.to_string(),
                "line 4: invalid DNS: not an IPv4 address",
                "{bad}"
            );
        }
        for empty in ["DNS =", "DNS = 198.51.100.53,", "DNS = , 198.51.100.53"] {
            assert_eq!(
                invalid(empty).to_string(),
                "line 4: invalid DNS: empty entry",
                "{empty}"
            );
        }
        // Five addresses, on one line or across two, are one too many.
        let five = "DNS = 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5";
        assert_eq!(invalid(five).to_string(), "line 4: invalid DNS: too many entries");
        let split = "DNS = 192.0.2.1, 192.0.2.2, 192.0.2.3\nDNS = 192.0.2.4, 192.0.2.5";
        assert_eq!(
            invalid(split).to_string(),
            "line 5: invalid DNS: too many entries"
        );
        // Four across two lines, in the order of the text.
        let four = "DNS = 192.0.2.1, 192.0.2.2\nDNS = 203.0.113.53, 198.51.100.53";
        let config = parse(&exit_with_line(dns, four)).unwrap();
        let expected: [Ipv4Addr; 4] = [
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            Ipv4Addr::new(203, 0, 113, 53),
            Ipv4Addr::new(198, 51, 100, 53),
        ];
        assert_eq!(config.dns(), expected);
        assert_form(&config);
    }

    /// xorshift64*, seeded: the property tests below draw from it, so a failure reproduces exactly.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }

        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
    }

    /// Arbitrary bytes, and bytes from the characters the grammar uses, parse or fail without a panic, and
    /// what parses has the form of the module documentation.
    #[test]
    fn arbitrary_bytes_parse_or_fail_without_a_panic() {
        let grammar = b"[]=#,./:\n\r \t0123456789abcdefABCDEFxXInterfacePeerDNSAllowedIPs";
        let mut rng = Rng(0x5EED_C0FF_EE00_0001);
        for _ in 0..20_000 {
            let len = rng.below(600);
            let bytes: Vec<u8> = if rng.below(2) == 0 {
                (0..len).map(|_| rng.next().to_le_bytes()[0]).collect()
            } else {
                (0..len).map(|_| grammar[rng.below(grammar.len())]).collect()
            };
            if let Ok(config) = parse(&String::from_utf8_lossy(&bytes)) {
                assert_form(&config);
            }
        }
    }

    /// Texts made by editing the two stock texts line by line with good and bad fragments: whatever parses
    /// has the form of the module documentation, both forms are reached, and no message shows a value (every
    /// fragment that could be echoed carries the marker `q7Xz`).
    #[test]
    fn edited_texts_keep_the_form_and_never_echo_a_value() {
        let fragments = [
            "[Interface]",
            "[Peer]",
            "[q7Xz]",
            "",
            "# q7Xz comment",
            "AllowedIPs = 0.0.0.0/0",
            "AllowedIPs = ::/0",
            "AllowedIPs = 0.0.0.0/0, ::/0",
            "AllowedIPs = 100.80.7.0/24",
            "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1",
            "AllowedIPs = 10.0.0.0/8",
            "AllowedIPs = q7Xz",
            "DNS = 198.51.100.53",
            "DNS = 192.0.2.1, 192.0.2.2, 203.0.113.53",
            "DNS = 2001:db8::53",
            "DNS = q7Xz.example.net",
            "DNS = 198.51.100.53, q7Xz",
            "DNS =",
            "MTU = 1420",
            "MTU = q7Xz",
            "Address = 100.80.7.21/32",
            "Address = fdf8:261a:56bb::15/128",
            "Endpoint = 192.0.2.1:51820",
            "Endpoint = q7Xz:0",
            "PresharedKey = q7XzAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "q7XzAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "q7Xz = 1",
            "ListenPort = 51820",
            "PersistentKeepalive = q7Xz",
        ];
        let mut rng = Rng(0x0DDB_A11C_0DE0_D00D);
        let (mut full, mut mesh_only) = (0_u32, 0_u32);
        for _ in 0..20_000 {
            let base = if rng.below(2) == 0 { STOCK } else { STOCK_EXIT };
            let mut lines: Vec<&str> = base.lines().collect();
            for _ in 0..rng.below(4) {
                let at = rng.below(lines.len() + 1);
                match rng.below(4) {
                    0 if at < lines.len() => {
                        lines.remove(at);
                    }
                    1 if at < lines.len() => lines[at] = rng.pick(&fragments),
                    2 if at < lines.len() => {
                        let other = rng.below(lines.len());
                        lines.swap(at, other);
                    }
                    _ => lines.insert(at, rng.pick(&fragments)),
                }
            }
            let separator = if rng.below(4) == 0 { "\r\n" } else { "\n" };
            let text = lines.join(separator);
            match parse(&text) {
                Ok(config) => {
                    assert_form(&config);
                    if config.full_tunnel() {
                        full += 1;
                    } else {
                        mesh_only += 1;
                    }
                }
                Err(err) => assert!(!err.to_string().contains("q7Xz"), "{err}\n{text}"),
            }
        }
        // Both forms must be reached, or the property says nothing about one of them.
        assert!(
            full > 1000 && mesh_only > 1000,
            "full {full}, mesh only {mesh_only}"
        );
    }

    #[test]
    fn parse_and_zeroize_wipes_buffer_on_ok_and_err() {
        let mut ok_buf = STOCK.as_bytes().to_vec();
        let cfg = parse_and_zeroize(&mut ok_buf).expect("valid stock config");
        assert!(cfg.private_key().is_some());
        assert!(ok_buf.iter().all(|&b| b == 0), "ok buffer must be zeroized");

        let mut err_buf =
            b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".to_vec();
        assert!(parse_and_zeroize(&mut err_buf).is_err());
        assert!(err_buf.iter().all(|&b| b == 0), "err buffer must be zeroized");
    }

    #[test]
    fn hopak_pqc_comment_directives_parse_redact_and_reject_invalid() {
        let seed_b64 = STANDARD.encode([0x44_u8; 32]);
        let spki_b64 = STANDARD.encode([0x88_u8; 32]);
        let text = format!(
            "\
[Interface]
# ordinary comment ignored
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
# Hopak-QuicSeed = {seed_b64}
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
# Hopak-GatewaySpki = {spki_b64}
Endpoint = vps.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64
PersistentKeepalive = 25
"
        );
        let cfg = parse(&text).expect("valid X.509 PQC spoke profile without PresharedKey");
        assert!(cfg.preshared_key().is_none());
        assert_eq!(cfg.quic_seed().expect("quic seed").expose(), &[0x44; 32]);
        assert_eq!(cfg.gateway_spki(), Some(&[0x88; 32]));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&seed_b64), "Debug must redact quic_seed: {dbg}");

        // Reject wrong section for Hopak-QuicSeed.
        let wrong_section = format!(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 100.80.7.20/32\n[Peer]\n# Hopak-QuicSeed = {seed_b64}\nPublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n"
        );
        assert!(
            matches!(
                parse(&wrong_section),
                Err(ConfigError::UnknownKey {
                    section: Section::Peer,
                    ..
                })
            ),
            "{:?}",
            parse(&wrong_section)
        );

        // Reject malformed base64 for Hopak-GatewaySpki.
        let bad_spki = text.replace(&spki_b64, "not-valid-base64");
        assert!(
            matches!(
                parse(&bad_spki),
                Err(ConfigError::InvalidValue {
                    key: Key::HopakGatewaySpki,
                    ..
                })
            ),
            "{:?}",
            parse(&bad_spki)
        );
    }
}
