//! The authority-signed mesh Certificate/Key Revocation List (CRL) in its validated form
//! (DESIGN.md section 3.6).
//!
//! [`RevocationList::from_payload`] decodes a CRL payload, checks every structural rule once, and keeps the
//! exact payload bytes that were signed. Verification against the roster's authority keys is the work of
//! `hopak-trust`.

use std::collections::BTreeMap;

use crate::check::{At, Kept, lapsed};
use crate::codes::{RevocationReason, RevocationTargetKind, SignedKind};
use crate::error::{Entry, Rule, ValidationError, ValueError};
use crate::ids::{CrlNumber, KeyId, MeshId, NodeId, WallTime};
use crate::keys::WgPublicKey;
use crate::signed;
use crate::wire;

/// Maximum number of revocation entries permitted inside a single mesh CRL.
///
/// Bounded to keep memory and verification cost predictable under hostile input while comfortably covering
/// rotated and compromised keys across large meshes.
pub const MAX_CRL_ENTRIES: usize = 1024;

/// Maximum validity window (`next_update - issued_at`) of a mesh CRL: 360 days, aligned with the mandatory
/// key expiration ceiling.
pub const MAX_CRL_VALIDITY_SECS: u64 = 360 * 86_400;

/// Maximum byte length of an X.509 certificate serial number (RFC 5280 section 4.1.2.2: 20 octets).
pub const MAX_CERT_SERIAL_LEN: usize = 20;

/// Normalizes an X.509 certificate serial number to its canonical minimal positive big-endian byte slice
/// (RFC 5280 section 4.1.2.2).
///
/// Strips all leading `0x00` octets (including ASN.1 DER positive-integer sign padding) and returns `None`
/// if the serial is empty, all-zero, or longer than [`MAX_CERT_SERIAL_LEN`] octets after stripping.
pub fn normalize_cert_serial(raw: &[u8]) -> Option<&[u8]> {
    let start = raw.iter().position(|&b| b != 0)?;
    let trimmed = raw.get(start..)?;
    (!trimmed.is_empty() && trimmed.len() <= MAX_CERT_SERIAL_LEN).then_some(trimmed)
}

/// Validates and canonicalizes a `CertSerial` CRL target.
///
/// Allows up to `MAX_CERT_SERIAL_LEN + 1` raw bytes before normalization so a valid RFC 5280 20-octet serial
/// with MSB >= `0x80` encoded as a 21-byte ASN.1 DER INTEGER (`[0x00, 0x80, ...]`) normalizes to its
/// canonical 20-byte minimal big-endian form, while non-padded >20-byte or all-zero serials are rejected.
fn parse_cert_serial_target(entry_at: At, raw: &[u8]) -> Result<RevocationTarget, ValidationError> {
    if raw.is_empty() || raw.len() > MAX_CERT_SERIAL_LEN + 1 {
        return Err(entry_at.fail(Rule::Value {
            field: "target",
            error: ValueError::Length {
                what: "certificate serial",
                expected: MAX_CERT_SERIAL_LEN,
                got: raw.len(),
            },
        }));
    }
    let Some(canonical) = normalize_cert_serial(raw) else {
        let got = if raw.iter().all(|&b| b == 0) { 0 } else { raw.len() };
        return Err(entry_at.fail(Rule::Value {
            field: "target",
            error: ValueError::Length {
                what: "certificate serial",
                expected: MAX_CERT_SERIAL_LEN,
                got,
            },
        }));
    };
    Ok(RevocationTarget::CertSerial(canonical.to_vec()))
}

/// What a [`RevocationEntry`] revokes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RevocationTarget {
    /// A revoked WireGuard (X25519) public key (mesh key, gateway key, spoke key, or announced next key).
    WgKey(WgPublicKey),
    /// A revoked Ed25519 signing key identifier (8-byte [`KeyId`], e.g. node identity key).
    SigKeyId(KeyId),
    /// A revoked X.509 certificate serial number (1 to [`MAX_CERT_SERIAL_LEN`] raw DER integer octets).
    CertSerial(Vec<u8>),
}

impl RevocationTarget {
    /// The wire kind number for this target.
    pub const fn kind(&self) -> RevocationTargetKind {
        match self {
            Self::WgKey(_) => RevocationTargetKind::WgKey,
            Self::SigKeyId(_) => RevocationTargetKind::SigKeyId,
            Self::CertSerial(_) => RevocationTargetKind::CertSerial,
        }
    }

    /// Raw wire bytes of the revoked target.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::WgKey(key) => key.as_bytes(),
            Self::SigKeyId(id) => id.as_bytes(),
            Self::CertSerial(serial) => serial.as_slice(),
        }
    }
}

/// One validated revocation entry inside a [`RevocationList`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    target: RevocationTarget,
    revoked_at: WallTime,
    reason: RevocationReason,
    node_id: Option<NodeId>,
}

impl RevocationEntry {
    /// The revoked key or certificate serial.
    #[inline]
    pub fn target(&self) -> &RevocationTarget {
        &self.target
    }

    /// When the target was revoked.
    #[inline]
    pub fn revoked_at(&self) -> WallTime {
        self.revoked_at
    }

    /// RFC 5280 revocation reason.
    #[inline]
    pub fn reason(&self) -> RevocationReason {
        self.reason
    }

    /// Optional node id associated with the revoked key or certificate.
    #[inline]
    pub fn node_id(&self) -> Option<NodeId> {
        self.node_id
    }
}

/// An authority-signed mesh Certificate/Key Revocation List (CRL) with its structure checked.
///
/// A value exists only as the result of [`RevocationList::from_payload`]. It says nothing about who signed
/// the payload; verification against the roster's authorities lives in `hopak-trust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    payload: Kept,
    mesh_id: MeshId,
    crl_number: CrlNumber,
    issued_at: WallTime,
    next_update: WallTime,
    entries: Vec<RevocationEntry>,
}

impl RevocationList {
    /// The format number this version reads and writes.
    pub const FORMAT: u32 = 1;

    /// Decodes a CRL payload, checks every structural rule once, and keeps the original payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::Decode`] for payloads exceeding [`signed::MAX_CRL_LEN`] or malformed
    /// protobuf, and [`ValidationError::Invalid`] when format, mesh id, CRL number, validity window,
    /// entry count, entry targets, or duplicate targets break the rules.
    pub fn from_payload(payload: Vec<u8>) -> Result<Self, ValidationError> {
        let at = At::new(SignedKind::Crl, Entry::Object);
        // Check field 1 (`format`) before decoding the rest, mirroring `Roster::from_payload`: a future CRL
        // format may change other field types and must report `UnknownFormat` instead of malformed protobuf.
        match signed::crl_format(&payload)? {
            Self::FORMAT => {}
            0 => return Err(at.fail(Rule::Missing { field: "format" })),
            got => return Err(ValidationError::UnknownFormat { got }),
        }
        let wire: wire::RevocationList = signed::decode_payload(&payload)?;
        let mesh_id = at.value("mesh_id", wire.mesh_id.as_slice())?;
        at.present("crl_number", wire.crl_number != 0)?;
        let crl_number = CrlNumber::from(wire.crl_number);
        at.present("issued_at", wire.issued_at != 0)?;
        let issued_at = WallTime::from(wire.issued_at);
        at.present("next_update", wire.next_update != 0)?;
        let next_update = WallTime::from(wire.next_update);
        match next_update.secs_since(issued_at) {
            None | Some(0) => {
                return Err(at.fail(Rule::EmptyCrlValidity {
                    issued_at,
                    next_update,
                }));
            }
            Some(validity) if validity > MAX_CRL_VALIDITY_SECS => {
                return Err(at.fail(Rule::LongCrlValidity {
                    issued_at,
                    next_update,
                }));
            }
            Some(_) => {}
        }
        if wire.entries.len() > MAX_CRL_ENTRIES {
            return Err(at.fail(Rule::TooMany {
                field: "entries",
                got: wire.entries.len(),
                max: MAX_CRL_ENTRIES,
            }));
        }

        let mut entries = Vec::with_capacity(wire.entries.len());
        let mut seen: BTreeMap<RevocationTarget, Entry> = BTreeMap::new();
        for (index, raw) in wire.entries.into_iter().enumerate() {
            let entry_at = At::new(SignedKind::Crl, Entry::CrlEntry { index });
            let kind: RevocationTargetKind = entry_at.value("target_kind", raw.target_kind)?;
            let target = match kind {
                RevocationTargetKind::WgKey => {
                    let key: WgPublicKey = entry_at.value("target", raw.target.as_slice())?;
                    RevocationTarget::WgKey(key)
                }
                RevocationTargetKind::SigKeyId => {
                    let id: KeyId = entry_at.value("target", raw.target.as_slice())?;
                    RevocationTarget::SigKeyId(id)
                }
                RevocationTargetKind::CertSerial => parse_cert_serial_target(entry_at, &raw.target)?,
            };
            entry_at.present("revoked_at", raw.revoked_at != 0)?;
            let revoked_at = WallTime::from(raw.revoked_at);
            let reason: RevocationReason = entry_at.value("reason", raw.reason)?;
            let node_id = if raw.node_id == 0 {
                None
            } else {
                Some(entry_at.value("node_id", raw.node_id)?)
            };
            if let Some(first) = seen.insert(target.clone(), entry_at.entry()) {
                return Err(entry_at.fail(Rule::DuplicateCrlTarget { first }));
            }
            entries.push(RevocationEntry {
                target,
                revoked_at,
                reason,
                node_id,
            });
        }

        Ok(Self {
            payload: Kept::new(payload),
            mesh_id,
            crl_number,
            issued_at,
            next_update,
            entries,
        })
    }

    /// The exact payload bytes that were signed.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The mesh this CRL belongs to.
    #[inline]
    pub fn mesh_id(&self) -> MeshId {
        self.mesh_id
    }

    /// Monotonic CRL sequence number (>= 1).
    #[inline]
    pub fn crl_number(&self) -> CrlNumber {
        self.crl_number
    }

    /// When this CRL was signed.
    #[inline]
    pub fn issued_at(&self) -> WallTime {
        self.issued_at
    }

    /// Recommended next update time.
    #[inline]
    pub fn next_update(&self) -> WallTime {
        self.next_update
    }

    /// Whether the CRL has passed its `next_update` timestamp at `now`.
    pub fn is_stale(&self, now: WallTime) -> bool {
        lapsed(self.next_update, now)
    }

    /// All validated revocation entries, in wire order.
    #[inline]
    pub fn entries(&self) -> &[RevocationEntry] {
        &self.entries
    }

    /// Returns the revocation entry matching WireGuard public key `key`, if present.
    pub fn entry_for_wg_key(&self, key: WgPublicKey) -> Option<&RevocationEntry> {
        self.entries
            .iter()
            .find(|entry| matches!(entry.target, RevocationTarget::WgKey(k) if k == key))
    }

    /// Whether WireGuard public key `key` is revoked in this CRL.
    pub fn is_wg_key_revoked(&self, key: WgPublicKey) -> bool {
        self.entry_for_wg_key(key).is_some()
    }

    /// Returns the revocation entry matching signing key id `key_id`, if present.
    pub fn entry_for_sig_key(&self, key_id: KeyId) -> Option<&RevocationEntry> {
        self.entries
            .iter()
            .find(|entry| matches!(entry.target, RevocationTarget::SigKeyId(id) if id == key_id))
    }

    /// Whether signing key id `key_id` is revoked in this CRL.
    pub fn is_sig_key_revoked(&self, key_id: KeyId) -> bool {
        self.entry_for_sig_key(key_id).is_some()
    }

    /// Returns the revocation entry matching X.509 certificate serial `serial`, if present.
    ///
    /// Normalizes `serial` via [`normalize_cert_serial`] so leading `0x00` DER sign-padding bytes compare
    /// identically to canonical minimal big-endian serials.
    pub fn entry_for_cert_serial(&self, serial: &[u8]) -> Option<&RevocationEntry> {
        let canonical = normalize_cert_serial(serial)?;
        self.entries.iter().find(
            |entry| matches!(&entry.target, RevocationTarget::CertSerial(s) if s.as_slice() == canonical),
        )
    }

    /// Whether X.509 certificate serial `serial` is revoked in this CRL.
    pub fn is_cert_serial_revoked(&self, serial: &[u8]) -> bool {
        self.entry_for_cert_serial(serial).is_some()
    }
}
