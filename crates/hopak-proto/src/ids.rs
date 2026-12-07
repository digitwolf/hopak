//! Identifiers, counters and times that every crate shares (DESIGN.md section 12.1).
//!
//! Each is a newtype with a private field, so that a serial cannot be passed where a sequence number is
//! meant, nor a mesh id where a key is. A value converts from its wire form once, where it enters, and is
//! carried as the type from there.

use std::fmt;

use crate::error::ValueError;
use crate::hash::sha384;
use crate::text::write_hex;

/// Defines a fixed-size byte string with a private field: the constructor from an array, the checked
/// conversion from the wire form (a byte slice), the conversions back, and `Debug` through `Display`.
macro_rules! byte_newtype {
    ($(#[$doc:meta])* $name:ident, $len:literal, $what:literal, $write:path) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// The length in bytes.
            pub const LEN: usize = $len;

            /// Wraps bytes that are known to be this value.
            #[inline]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The bytes, as they travel on the wire.
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = ValueError;

            /// Converts from the wire form, which has no fixed length.
            fn try_from(wire: &[u8]) -> Result<Self, ValueError> {
                <[u8; $len]>::try_from(wire).map(Self).map_err(|_| ValueError::Length {
                    what: $what,
                    expected: $len,
                    got: wire.len(),
                })
            }
        }

        impl From<$name> for Vec<u8> {
            fn from(value: $name) -> Self {
                value.0.to_vec()
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                $write(f, &self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }
    };
}
pub(crate) use byte_newtype;

/// A member, spoke or invite number: 16 bits, assigned in the roster and never reused (DESIGN.md section
/// 7.1).
///
/// Every address of a node follows from this number. 0 and 65535 are a host number in no mesh prefix, so
/// they are never a node id; the mesh IPv4 prefix sets a lower ceiling ([`Mesh4::max_node_id`]).
///
/// [`Mesh4::max_node_id`]: crate::Mesh4::max_node_id
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u16);

impl NodeId {
    /// The lowest node id.
    pub const MIN: Self = Self(1);
    /// The highest node id, which only a /16 mesh can issue.
    pub const MAX: Self = Self(65_534);

    /// The node id with this number, or `None` for 0 and 65535.
    pub const fn new(id: u16) -> Option<Self> {
        if id >= Self::MIN.0 && id <= Self::MAX.0 {
            Some(Self(id))
        } else {
            None
        }
    }

    /// The number.
    #[inline]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u32> for NodeId {
    type Error = ValueError;

    /// Converts from the wire form, a `uint32`.
    fn try_from(wire: u32) -> Result<Self, ValueError> {
        u16::try_from(wire)
            .ok()
            .and_then(Self::new)
            .ok_or(ValueError::NodeId { got: wire })
    }
}

impl TryFrom<u16> for NodeId {
    type Error = ValueError;

    fn try_from(id: u16) -> Result<Self, ValueError> {
        Self::new(id).ok_or(ValueError::NodeId { got: u32::from(id) })
    }
}

impl From<NodeId> for u32 {
    fn from(id: NodeId) -> Self {
        Self::from(id.0)
    }
}

impl From<NodeId> for u16 {
    fn from(id: NodeId) -> Self {
        id.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

byte_newtype! {
    /// The identity of a mesh: 32 random bytes chosen at `init` (DESIGN.md section 2.3). It is bound into
    /// every signature and the ULA prefix follows from it.
    MeshId, 32, "mesh id", write_hex
}

byte_newtype! {
    /// The short name of a signature public key: the first 8 bytes of SHA-256 over the key in its wire
    /// form (DESIGN.md section 2.3). [`SigPublicKey::key_id`] computes it.
    ///
    /// [`SigPublicKey::key_id`]: crate::SigPublicKey::key_id
    KeyId, 8, "key id", write_hex
}

byte_newtype! {
    /// The hash of a roster: SHA-256 of its payload bytes as they were signed (DESIGN.md section 13.1).
    /// `hopak-trust` computes it; this type only carries it.
    RosterHash, 32, "roster hash", write_hex
}

byte_newtype! {
    /// The commitment to a spoke's preshared key in its roster entry: SHA-256 over the label
    /// `hopak/v1/psk`, the mesh id, the node id and the key (DESIGN.md section 13.1). A gateway installs a
    /// preshared key only if it matches. `hopak-trust` computes it; this type only carries it.
    PskCommit, 32, "PSK commitment", write_hex
}

byte_newtype! {
    /// The commitment to a node's or spoke's QUIC TLS `SubjectPublicKeyInfo`: SHA-256 over the domain label
    /// `hopak/v1/quic-spki` and the DER-encoded SPKI bytes (DESIGN.md section 10.4). Binds a peer's
    /// self-issued post-quantum QUIC identity to its signed `NodeRecord` or `Spoke` entry without TOFU.
    QuicSpkiCommit, 32, "QUIC SPKI commitment", write_hex
}

byte_newtype! {
    /// The 48-byte commitment to an authority's signature public key carried in an `hpk2.` join token:
    /// SHA-384 over the domain label `hopak/v2/token-auth` and the key's wire form (`type_byte || key_bytes`)
    /// (DESIGN.md section 3.3, row 171). Keeps post-quantum authority join tokens compact enough for QR codes
    /// while preserving 192-bit quantum preimage security.
    AuthorityKeyCommit, 48, "authority key commitment", write_hex
}

impl AuthorityKeyCommit {
    /// Domain-separation label hashed ahead of the authority public key's wire bytes.
    pub const LABEL: &'static [u8] = b"hopak/v2/token-auth";

    /// Computes the commitment over an encoded wire public key (`type_byte || key_bytes`).
    pub fn of_wire(wire_pub: &[u8]) -> Self {
        Self(sha384(&[Self::LABEL, wire_pub]))
    }

    /// Computes the commitment over `alg_byte || key_bytes` without allocating a wire buffer.
    pub(crate) fn of_parts(alg_byte: u8, key_bytes: &[u8]) -> Self {
        Self(sha384(&[Self::LABEL, &[alg_byte], key_bytes]))
    }
}

/// The serial number of a roster (DESIGN.md section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Serial(u64);

impl Serial {
    /// The largest step a rank-0 (recovery) successor roster may take. The bound keeps a roster signed at
    /// the highest serial from freezing the mesh.
    pub const MAX_STEP: u64 = 1 << 32;

    /// The largest step a working (`rank > 0`) authority's successor roster may take. Tightening the step
    /// bound for working keys prevents a compromised rank-1 key from jumping by `2^32` repeatedly and
    /// evicting sync bridges past `MAX_BRIDGES`.
    pub const WORKING_MAX_STEP: u64 = 1_024;

    /// The number.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Whether a roster with serial `next` may replace one with serial `self`: `next` is higher, by at most
    /// [`Self::MAX_STEP`]. An equal or lower serial is a replay or a rollback.
    pub fn accepts_successor(self, next: Self) -> bool {
        self.accepts_successor_within(next, Self::MAX_STEP)
    }

    /// Whether a working (`rank > 0`) authority's roster with serial `next` may replace one with serial
    /// `self`: `next` is higher, by at most [`Self::WORKING_MAX_STEP`].
    pub fn accepts_working_successor(self, next: Self) -> bool {
        self.accepts_successor_within(next, Self::WORKING_MAX_STEP)
    }

    /// Whether `next` is strictly higher than `self` by at most `max_step`.
    pub fn accepts_successor_within(self, next: Self, max_step: u64) -> bool {
        next.0
            .checked_sub(self.0)
            .is_some_and(|step| (1..=max_step).contains(&step))
    }

    /// The serial an admin tool signs on top of this one, or `None` at the highest serial.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl From<u64> for Serial {
    fn from(wire: u64) -> Self {
        Self(wire)
    }
}

impl From<Serial> for u64 {
    fn from(serial: Serial) -> Self {
        serial.0
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The sequence number of a node record (DESIGN.md section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordSeq(u64);

impl RecordSeq {
    /// The number.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for RecordSeq {
    fn from(wire: u64) -> Self {
        Self(wire)
    }
}

impl From<RecordSeq> for u64 {
    fn from(seq: RecordSeq) -> Self {
        seq.0
    }
}

impl fmt::Display for RecordSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The monotonic sequence number of a mesh Certificate/Key Revocation List (CRL) (DESIGN.md section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CrlNumber(u64);

impl CrlNumber {
    /// The largest step a successor CRL may take in live operation (65 536). Prevents a compromised working
    /// authority from jumping to `u64::MAX` and freezing CRL progression (DESIGN.md section 3.6).
    pub const MAX_STEP: u64 = 1 << 16;

    /// The number.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Whether a CRL with number `next` may succeed one with number `self` in live operation: strictly
    /// higher by at most [`Self::MAX_STEP`].
    pub fn accepts_successor(self, next: Self) -> bool {
        next.0
            .checked_sub(self.0)
            .is_some_and(|step| (1..=Self::MAX_STEP).contains(&step))
    }

    /// The next CRL number (`self + 1`), or `None` on overflow.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl From<u64> for CrlNumber {
    fn from(wire: u64) -> Self {
        Self(wire)
    }
}

impl From<CrlNumber> for u64 {
    fn from(number: CrlNumber) -> Self {
        number.0
    }
}

impl fmt::Display for CrlNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Wall-clock time in whole seconds since the Unix epoch, as on the wire (DESIGN.md section 12.1).
///
/// It is compared with signed dates such as `not_after` and `issued_at`. The driver reads the clock and
/// passes the value in; nothing in the sans-IO crates reads one. Monotonic time is a different type, `Mono`
/// in `hopak-core`, so the two cannot be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WallTime(u64);

impl WallTime {
    /// The seconds since the Unix epoch.
    #[inline]
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// The time `secs` seconds later, or `None` if that is past the last second a `u64` can count.
    pub fn checked_add_secs(self, secs: u64) -> Option<Self> {
        self.0.checked_add(secs).map(Self)
    }

    /// The seconds from `earlier` to this time, or `None` if `earlier` is in fact later.
    pub fn secs_since(self, earlier: Self) -> Option<u64> {
        self.0.checked_sub(earlier.0)
    }
}

impl From<u64> for WallTime {
    fn from(secs: u64) -> Self {
        Self(secs)
    }
}

impl From<WallTime> for u64 {
    fn from(time: WallTime) -> Self {
        time.0
    }
}

impl fmt::Display for WallTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
