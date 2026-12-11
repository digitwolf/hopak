//! The node record and the two small signed objects, the redemption and the freshness statement, in their
//! validated form (DESIGN.md sections 3.2, 10.3 and 13.2).
//!
//! Each `from_payload` decodes a payload and checks what the object alone can show: lengths, key type
//! bytes, node id and port ranges, endpoint texts, `not_after`. What needs a roster (is this node a member,
//! is that key its identity key), another record (is the sequence number higher) or a clock (has it
//! expired) is the work of `hopak-trust` and `hopak-core`. So is the signature.

use std::fmt;
use std::net::SocketAddr;

use crate::check::{At, Kept, lapsed};
use crate::codes::SignedKind;
use crate::error::{Entry, Rule, ValidationError};
use crate::ids::{CrlNumber, MeshId, NodeId, QuicSpkiCommit, RecordSeq, RosterHash, Serial, WallTime};
use crate::keys::{SigPublicKey, WgPublicKey};
use crate::signed;
use crate::wire;

/// The spoke interface of a gateway, as its node record states it: the WireGuard key of `hpk-gw0`, which
/// every spoke configuration pins, and the UDP port it listens on (DESIGN.md section 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayInterface {
    key: WgPublicKey,
    port: u16,
}

impl GatewayInterface {
    /// The gateway key.
    #[inline]
    pub fn key(&self) -> WgPublicKey {
        self.key
    }

    /// The UDP port, never 0.
    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Soft key-rotation interval in seconds: 90 days (DESIGN.md section 3.6).
///
/// Once a node's WireGuard mesh key or X.509 leaf certificate reaches 90 days of age, automatic rotation is
/// triggered and status/alarms report `rotation_due` during the grace window up to
/// [`KEY_MAX_LIFETIME_SECS`].
pub const KEY_ROTATION_SECS: u64 = 90 * 24 * 3600;

/// Mandatory hard key-expiration lifetime in seconds: 360 days (DESIGN.md section 3.6).
///
/// Any mesh key or X.509 participant/admin certificate older than 360 days is unconditionally expired and
/// refused for application traffic.
pub const KEY_MAX_LIFETIME_SECS: u64 = 360 * 24 * 3600;

/// Lifecycle phase of a key or certificate under the 90-day soft rotation / 360-day mandatory expiration
/// policy (DESIGN.md section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyLifecycle {
    /// Key age is under 90 days (healthy).
    Current,
    /// Key age is at least 90 days and under 360 days (soft-rotation grace window; rotate soon).
    RotationDue,
    /// Key age has reached or exceeded 360 days (mandatory hard expiration).
    Expired,
}

impl KeyLifecycle {
    /// Evaluates the lifecycle state of a key created at `key_issued_at` as of `now`.
    pub fn evaluate(key_issued_at: WallTime, now: WallTime) -> Self {
        let Some(age) = now.secs_since(key_issued_at) else {
            return Self::Current;
        };
        if age >= KEY_MAX_LIFETIME_SECS {
            Self::Expired
        } else if age >= KEY_ROTATION_SECS {
            Self::RotationDue
        } else {
            Self::Current
        }
    }

    /// Canonical lowercase label for JSON status and metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::RotationDue => "rotation_due",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for KeyLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A node's own statement of its WireGuard keys, with its structure checked (DESIGN.md sections 3.2 and
/// 13.2).
///
/// A value exists only as the result of [`NodeRecord::from_payload`]. It says nothing about who signed the
/// payload, nor whether the node is a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    payload: Kept,
    mesh_id: MeshId,
    node_id: NodeId,
    seq: RecordSeq,
    wg_key: WgPublicKey,
    gateway: Option<GatewayInterface>,
    wg_port: u16,
    cap: u32,
    features: u32,
    local_endpoints: Vec<SocketAddr>,
    issued_at: WallTime,
    not_after: WallTime,
    next_wg_key: Option<WgPublicKey>,
    key_issued_at: Option<WallTime>,
    quic_spki_commit: Option<QuicSpkiCommit>,
    gw_quic_spki_commit: Option<QuicSpkiCommit>,
}

impl NodeRecord {
    /// The feature bit of a mobile node. A reader ignores the bits it does not know (DESIGN.md section
    /// 13.2).
    const FEATURE_MOBILE: u32 = 1;
    /// Lowest capability version that must populate `key_issued_at` (DESIGN.md section 3.6). Nodes at or
    /// above this capability cannot omit `key_issued_at` to evade the mandatory 360-day key lifetime.
    pub const KEY_ISSUED_AT_REQUIRED_CAP: u32 = 4;
    /// The longest validity a record may state, `not_after` less `issued_at`, in seconds: 90 days, the
    /// validity an agent writes (DESIGN.md sections 3.2 and 13.2). A record that claims longer is refused,
    /// so that one record signed under a wrong clock or with a copied identity key cannot outlive every
    /// later one.
    pub const MAX_VALIDITY_SECS: u64 = 90 * 24 * 3600;

    /// Decodes a node record payload, checks its structure and keeps the bytes.
    ///
    /// Call it on a payload whose signature was verified, or on one this process built to sign.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Decode`] for a payload over 4 KiB or one that is no node record message, and
    /// [`ValidationError::Invalid`] with the rule: a mesh id or a key of the wrong length, a node id or a
    /// port out of range, a gateway key without its port or the reverse, a capability of 0, more than
    /// [`MAX_ENDPOINTS`](crate::MAX_ENDPOINTS) local endpoints or one that is not `address:port`, a
    /// `not_after` of 0, one that is not later than `issued_at`, or one more than
    /// [`Self::MAX_VALIDITY_SECS`] after it.
    pub fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
        let wire: wire::NodeRecord = signed::decode_payload(&payload)?;
        let at = At::new(SignedKind::NodeRecord, Entry::Object);
        let mesh_id = at.value("mesh_id", wire.mesh_id.as_slice())?;
        let node_id = at.value("node_id", wire.node_id)?;
        let wg_key = at.value("wg_pub", wire.wg_pub.as_slice())?;
        let gateway = match (wire.gw_pub.is_empty(), wire.gw_port) {
            (true, 0) => None,
            (true, _) | (false, 0) => return Err(at.fail(Rule::GatewayHalf)),
            (false, port) => Some(GatewayInterface {
                key: at.value("gw_pub", wire.gw_pub.as_slice())?,
                port: at.port("gw_port", port)?,
            }),
        };
        let wg_port = at.port("wg_port", wire.wg_port)?;
        // The capability numbers start at 1, so 0 is a record that states none (DESIGN.md section 13.2).
        let cap = at.range("cap", wire.cap, 1, u32::MAX)?;
        let local_endpoints = at.socket_addrs("local_endpoints", &wire.local_endpoints)?;
        let issued_at = WallTime::from(wire.issued_at);
        let not_after = at.not_after(wire.not_after)?;
        match not_after.secs_since(issued_at) {
            None | Some(0) => return Err(at.fail(Rule::EmptyValidity { issued_at, not_after })),
            Some(validity) if validity > Self::MAX_VALIDITY_SECS => {
                return Err(at.fail(Rule::LongValidity { issued_at, not_after }));
            }
            Some(_) => {}
        }
        let next_wg_key = if wire.next_wg_pub.is_empty() {
            None
        } else {
            Some(at.value("next_wg_pub", wire.next_wg_pub.as_slice())?)
        };
        let key_issued_at = if wire.key_issued_at == 0 {
            if cap >= Self::KEY_ISSUED_AT_REQUIRED_CAP {
                return Err(at.fail(Rule::Missing {
                    field: "key_issued_at",
                }));
            }
            None
        } else {
            let created = WallTime::from(wire.key_issued_at);
            if created > issued_at {
                return Err(at.fail(Rule::KeyIssuedAfterRecord {
                    key_issued_at: created,
                    issued_at,
                }));
            }
            Some(created)
        };
        let quic_spki_commit = if wire.quic_spki_commit.is_empty() {
            None
        } else {
            Some(at.value("quic_spki_commit", wire.quic_spki_commit.as_slice())?)
        };
        let gw_quic_spki_commit = if wire.gw_quic_spki_commit.is_empty() {
            None
        } else {
            Some(at.value("gw_quic_spki_commit", wire.gw_quic_spki_commit.as_slice())?)
        };
        Ok(Self {
            payload: Kept::new(payload),
            mesh_id,
            node_id,
            seq: RecordSeq::from(wire.seq),
            wg_key,
            gateway,
            wg_port,
            cap,
            features: wire.features,
            local_endpoints,
            issued_at,
            not_after,
            next_wg_key,
            key_issued_at,
            quic_spki_commit,
            gw_quic_spki_commit,
        })
    }

    /// The payload bytes exactly as they were given to [`Self::from_payload`], unknown fields included: what
    /// is stored and forwarded, and what two records with one sequence number are compared by.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The mesh this record says it belongs to.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// The node that issued the record.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The sequence number.
    #[inline]
    pub fn seq(&self) -> RecordSeq {
        self.seq
    }

    /// The WireGuard public key of the mesh interface.
    #[inline]
    pub fn wg_key(&self) -> WgPublicKey {
        self.wg_key
    }

    /// The UDP port of the mesh interface, never 0.
    #[inline]
    pub fn wg_port(&self) -> u16 {
        self.wg_port
    }

    /// The spoke interface, which only a gateway states.
    #[inline]
    pub fn gateway(&self) -> Option<GatewayInterface> {
        self.gateway
    }

    /// The capability number of the node's software, at least 1.
    #[inline]
    pub fn cap(&self) -> u32 {
        self.cap
    }

    /// Whether the node says it is a mobile device.
    #[inline]
    pub fn is_mobile(&self) -> bool {
        self.features & Self::FEATURE_MOBILE != 0
    }

    /// The node's own interface addresses, which relays and gateways publish: at most
    /// [`MAX_ENDPOINTS`](crate::MAX_ENDPOINTS), each with a port that is not 0. They are candidates like
    /// any other and pass the sanitiser before use.
    #[inline]
    pub fn local_endpoints(&self) -> &[SocketAddr] {
        &self.local_endpoints
    }

    /// When the record was signed, by the node's clock.
    #[inline]
    pub fn issued_at(&self) -> WallTime {
        self.issued_at
    }

    /// When the record expires: later than [`Self::issued_at`], by at most [`Self::MAX_VALIDITY_SECS`].
    #[inline]
    pub fn not_after(&self) -> WallTime {
        self.not_after
    }

    /// Whether the record has expired at `now`: `now` is at or past [`Self::not_after`].
    pub fn is_expired(&self, now: WallTime) -> bool {
        lapsed(self.not_after, now)
    }

    /// The next WireGuard public key of the mesh interface, announced before the rekey of a static peer
    /// (DESIGN.md section 3.6).
    #[inline]
    pub fn next_wg_key(&self) -> Option<WgPublicKey> {
        self.next_wg_key
    }

    /// When the current WireGuard mesh key (`wg_pub`) was first minted or activated, or `None` on legacy
    /// (`cap < 4`) records that omitted `key_issued_at`.
    #[inline]
    pub fn key_issued_at(&self) -> Option<WallTime> {
        self.key_issued_at
    }

    /// The effective key creation timestamp used for lifecycle enforcement: [`Self::key_issued_at`] when
    /// stated, or [`Self::issued_at`] for legacy (`cap < 4`) records that omitted it so no key is immortal.
    #[inline]
    pub fn effective_key_issued_at(&self) -> WallTime {
        self.key_issued_at.unwrap_or(self.issued_at)
    }

    /// Optional 32-byte commitment to the node's QUIC TLS SPKI (DESIGN.md section 10.4).
    #[inline]
    pub fn quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.quic_spki_commit
    }

    /// Optional 32-byte commitment to the node's spoke-gateway (`hpk-gw0`) QUIC TLS SPKI
    /// (DESIGN.md sections 9.1 and 10.4).
    #[inline]
    pub fn gw_quic_spki_commit(&self) -> Option<QuicSpkiCommit> {
        self.gw_quic_spki_commit
    }

    /// The time at which soft key rotation becomes due (`effective_key_issued_at + 90 days`).
    pub fn key_rotation_due_at(&self) -> Option<WallTime> {
        self.effective_key_issued_at().checked_add_secs(KEY_ROTATION_SECS)
    }

    /// The mandatory key expiration deadline (`effective_key_issued_at + 360 days`).
    pub fn key_expires_at(&self) -> Option<WallTime> {
        self.effective_key_issued_at()
            .checked_add_secs(KEY_MAX_LIFETIME_SECS)
    }

    /// Evaluates the 90-day rotation / 360-day mandatory expiration lifecycle of this record's mesh key at
    /// `now`. Legacy (`cap < 4`) records without `key_issued_at` evaluate against `issued_at` rather than
    /// remaining immortal.
    pub fn key_lifecycle(&self, now: WallTime) -> KeyLifecycle {
        KeyLifecycle::evaluate(self.effective_key_issued_at(), now)
    }

    /// Whether the node's mesh key has entered the 90-day soft-rotation grace window (or expired) at `now`.
    pub fn is_key_rotation_due(&self, now: WallTime) -> bool {
        matches!(
            self.key_lifecycle(now),
            KeyLifecycle::RotationDue | KeyLifecycle::Expired
        )
    }

    /// Whether the node's mesh key has reached its mandatory 360-day expiration deadline at `now`.
    pub fn is_key_expired(&self, now: WallTime) -> bool {
        self.key_lifecycle(now) == KeyLifecycle::Expired
    }
}

/// The proof that an invitation was used, with its structure checked (DESIGN.md sections 3.4 and 13.2).
///
/// A value exists only as the result of [`Redemption::from_payload`]. It says nothing about who signed the
/// payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption {
    payload: Kept,
    mesh_id: MeshId,
    node_id: NodeId,
    identity_key: SigPublicKey,
    time: WallTime,
}

impl Redemption {
    /// Decodes a redemption payload, checks its structure and keeps the bytes.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Decode`] for a payload over 256 bytes or one that is no redemption message, and
    /// [`ValidationError::Invalid`] for a mesh id of the wrong length, a number that is no node id, or an
    /// identity key of an unknown type or the wrong length.
    pub fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
        let wire: wire::Redemption = signed::decode_payload(&payload)?;
        let at = At::new(SignedKind::Redemption, Entry::Object);
        let mesh_id = at.value("mesh_id", wire.mesh_id.as_slice())?;
        let node_id = at.value("node_id", wire.node_id)?;
        let identity_key = at.value("identity_pub", wire.identity_pub.as_slice())?;
        Ok(Self {
            payload: Kept::new(payload),
            mesh_id,
            node_id,
            identity_key,
            time: WallTime::from(wire.time),
        })
    }

    /// The payload bytes exactly as they were given to [`Self::from_payload`].
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The mesh the invitation belongs to.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// The node id of the invitation.
    #[inline]
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The signature public key the newcomer generated as its identity.
    #[inline]
    pub fn identity_key(&self) -> SigPublicKey {
        self.identity_key.clone()
    }

    /// When the newcomer signed the redemption, by its own clock.
    #[inline]
    pub fn time(&self) -> WallTime {
        self.time
    }
}

/// A witness's statement that a roster was current at some time, with its structure checked (DESIGN.md
/// sections 10.3 and 13.2).
///
/// A value exists only as the result of [`FreshnessStmt::from_payload`]. It says nothing about who signed
/// the payload, nor whether that node is a witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessStmt {
    payload: Kept,
    mesh_id: MeshId,
    serial: Serial,
    roster_hash: RosterHash,
    time: WallTime,
    crl_number: Option<CrlNumber>,
}

impl FreshnessStmt {
    /// Decodes a freshness statement payload, checks its structure and keeps the bytes.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Decode`] for a payload over 256 bytes or one that is no freshness statement
    /// message, and [`ValidationError::Invalid`] for a mesh id or a roster hash of the wrong length or a
    /// serial of 0, which no roster has.
    pub fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
        let wire: wire::FreshnessStmt = signed::decode_payload(&payload)?;
        let at = At::new(SignedKind::Freshness, Entry::Object);
        let mesh_id = at.value("mesh_id", wire.mesh_id.as_slice())?;
        at.present("serial", wire.serial != 0)?;
        let roster_hash = at.value("roster_hash", wire.roster_hash.as_slice())?;
        let crl_number = (wire.crl_number != 0).then(|| CrlNumber::from(wire.crl_number));
        Ok(Self {
            payload: Kept::new(payload),
            mesh_id,
            serial: Serial::from(wire.serial),
            roster_hash,
            time: WallTime::from(wire.time),
            crl_number,
        })
    }

    /// The payload bytes exactly as they were given to [`Self::from_payload`].
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The mesh the statement belongs to.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// The serial number of the roster the witness holds, never 0.
    #[inline]
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// The hash of that roster.
    #[inline]
    pub fn roster_hash(&self) -> RosterHash {
        self.roster_hash
    }

    /// When the witness signed the statement, by its own clock.
    #[inline]
    pub fn time(&self) -> WallTime {
        self.time
    }

    /// The CRL sequence number the witness held when signing, or `None` if 0 / omitted by an older witness.
    #[inline]
    pub fn crl_number(&self) -> Option<CrlNumber> {
        self.crl_number
    }
}

// Records and statements are shared between the tasks of a process, like the roster.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<NodeRecord>();
    shared::<Redemption>();
    shared::<FreshnessStmt>();
};
