//! Scoped RBAC permissions for web users and iOS mTLS admin certificates.
//!
//! Every API endpoint declares the exact [`Permission`] it requires. Both web sessions and
//! iOS client certificates carry a [`PermissionSet`] that is checked before invoking the backend.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::WebError;

/// Individual administrative capability that may be granted to a web user or iOS admin certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Inspect mesh status, peers, spokes, invites, policy, doctor checks, metrics, and logs.
    Read,
    /// Add, renew, toggle internet exit, and revoke stock/iOS WireGuard devices (spokes).
    Devices,
    /// Create join invites, inspect pending enrolments, confirm fingerprints, and withdraw invites.
    Invites,
    /// Edit mesh member roles, tags, endpoints, and revoke members.
    Nodes,
    /// Test, plan, and apply access policy TOML.
    Policy,
    /// Inspect detailed UDP defense bans and issue manual bans or unbans.
    Defense,
    /// Manage web login accounts and issue or revoke iOS mTLS admin certificates.
    Certs,
    /// Check for, install, or roll back CNSA 2.0 PQC-verified official GitHub software updates.
    Updates,
}

impl Permission {
    /// Every defined permission in canonical order.
    pub const ALL: [Self; 8] = [
        Self::Read,
        Self::Devices,
        Self::Invites,
        Self::Nodes,
        Self::Policy,
        Self::Defense,
        Self::Certs,
        Self::Updates,
    ];

    /// Bitmask value of this permission.
    pub const fn bit(self) -> u16 {
        match self {
            Self::Read => 1 << 0,
            Self::Devices => 1 << 1,
            Self::Invites => 1 << 2,
            Self::Nodes => 1 << 3,
            Self::Policy => 1 << 4,
            Self::Defense => 1 << 5,
            Self::Certs => 1 << 6,
            Self::Updates => 1 << 7,
        }
    }

    /// Canonical lowercase wire and CLI name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Devices => "devices",
            Self::Invites => "invites",
            Self::Nodes => "nodes",
            Self::Policy => "policy",
            Self::Defense => "defense",
            Self::Certs => "certs",
            Self::Updates => "updates",
        }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Permission {
    type Err = WebError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "devices" | "spokes" => Ok(Self::Devices),
            "invites" => Ok(Self::Invites),
            "nodes" | "members" => Ok(Self::Nodes),
            "policy" => Ok(Self::Policy),
            "defense" => Ok(Self::Defense),
            "certs" | "access" => Ok(Self::Certs),
            "updates" | "update" => Ok(Self::Updates),
            other => Err(WebError::InvalidInput {
                message: format!(
                    "unknown permission {other:?}; expected read, devices, invites, nodes, policy, defense, \
                     certs, or updates"
                ),
            }),
        }
    }
}

/// Bitmask of valid [`Permission`] flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PermissionSet(u16);

impl PermissionSet {
    /// Mask of every defined permission bit.
    const ALL_BITS: u16 = Permission::Read.bit()
        | Permission::Devices.bit()
        | Permission::Invites.bit()
        | Permission::Nodes.bit()
        | Permission::Policy.bit()
        | Permission::Defense.bit()
        | Permission::Certs.bit()
        | Permission::Updates.bit();

    /// Empty permission set (denies all operations).
    pub const EMPTY: Self = Self(0);

    /// Read-only viewer preset (`read`).
    pub const VIEWER: Self = Self(Permission::Read.bit());

    /// Day-to-day network operator preset (`read`, `devices`, `invites`, `defense`).
    pub const OPERATOR: Self = Self(
        Permission::Read.bit()
            | Permission::Devices.bit()
            | Permission::Invites.bit()
            | Permission::Defense.bit(),
    );

    /// Full administrator preset (all 8 permissions).
    pub const FULL: Self = Self(Self::ALL_BITS);

    /// Builds a permission set from an iterator of permissions.
    pub fn from_iter_perms(perms: impl IntoIterator<Item = Permission>) -> Self {
        let mut bits = 0_u16;
        for perm in perms {
            bits |= perm.bit();
        }
        Self(bits)
    }

    /// Reconstructs a validated permission set from raw stored bits.
    pub fn from_bits(bits: u16) -> Result<Self, WebError> {
        if bits & !Self::ALL_BITS != 0 {
            return Err(WebError::InvalidInput {
                message: format!("unknown permission bitmask 0x{bits:04X}"),
            });
        }
        Ok(Self(bits))
    }

    /// Underlying bitmask for durable storage.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether no permissions are granted.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `perm` is granted.
    pub const fn contains(self, perm: Permission) -> bool {
        (self.0 & perm.bit()) != 0
    }

    /// Returns a new set with `perm` added.
    #[must_use]
    pub const fn with(self, perm: Permission) -> Self {
        Self(self.0 | perm.bit())
    }

    /// Returns `true` when every permission in `self` is also present in `other`.
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }

    /// Returns the permissions present in `self` that are absent from `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Returns `true` when this permission set includes at least one roster-signing capability
    /// (`devices`, `invites`, `nodes`, or `policy`).
    pub const fn can_sign_authority(self) -> bool {
        self.contains(Permission::Devices)
            || self.contains(Permission::Invites)
            || self.contains(Permission::Nodes)
            || self.contains(Permission::Policy)
    }

    /// Returns the permissions in canonical order.
    pub fn list(self) -> Vec<Permission> {
        Permission::ALL
            .into_iter()
            .filter(|perm| self.contains(*perm))
            .collect()
    }

    /// Canonical comma-separated permission list (used in X.509 SAN URI and CLI display).
    pub fn to_csv(self) -> String {
        self.list()
            .into_iter()
            .map(Permission::as_str)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Parses a comma-separated permission list or preset (`viewer`, `operator`, `full`, `admin`).
    ///
    /// Rejects empty lists so callers cannot accidentally mint a zero-privilege credential.
    pub fn parse_spec(spec: &str) -> Result<Self, WebError> {
        let mut set = Self::EMPTY;
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "viewer" | "readonly" => set = Self(set.0 | Self::VIEWER.0),
                "operator" => set = Self(set.0 | Self::OPERATOR.0),
                "full" | "admin" | "*" => set = Self::FULL,
                _ => {
                    let perm = Permission::from_str(trimmed)?;
                    set = set.with(perm);
                }
            }
        }
        if set.is_empty() {
            return Err(WebError::InvalidInput {
                message: "at least one permission is required".to_owned(),
            });
        }
        Ok(set)
    }
}

impl fmt::Display for PermissionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_csv())
    }
}

impl Serialize for PermissionSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.list().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PermissionSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<Permission>::deserialize(deserializer)?;
        Ok(Self::from_iter_perms(items))
    }
}

/// Unique principal scope binding an unlocked authority vault key to the exact browser login
/// session, mTLS client certificate, or local MCP session that unlocked it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VaultScope {
    /// Specific browser login session (opaque non-cookie session identifier).
    Session(String),
    /// Specific mTLS client certificate (`cert_id`).
    ClientCert(String),
    /// Specific local MCP server session (stdio or localhost Streamable HTTP session ID).
    Mcp(String),
}

/// Authenticated caller of the web or mTLS admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// Browser user authenticated via username/password session cookie.
    WebUser {
        /// Opaque non-cookie session identifier binding per-session authority vault state.
        session_id: String,
        /// Login username.
        username: String,
        /// Granted permissions.
        permissions: PermissionSet,
        /// Session-bound CSRF token verified on state-changing requests.
        csrf_token: String,
    },
    /// iOS or CLI client authenticated via mutual TLS X.509 client certificate.
    ClientCert {
        /// Unique hub-assigned certificate ID.
        cert_id: String,
        /// Human-readable device label.
        name: String,
        /// Optional associated mesh spoke/device name.
        spoke_name: Option<String>,
        /// SHA-256 fingerprint of the certificate DER (uppercase hex).
        fingerprint: String,
        /// Granted permissions (intersection of cert claims and hub store record).
        permissions: PermissionSet,
    },
}

impl Principal {
    /// Returns the principal-scoped vault key owner for this authenticated caller.
    pub fn vault_scope(&self) -> VaultScope {
        match self {
            Self::WebUser { session_id, .. } => VaultScope::Session(session_id.clone()),
            Self::ClientCert { cert_id, .. } => VaultScope::ClientCert(cert_id.clone()),
        }
    }
    /// Permissions granted to this principal.
    pub const fn permissions(&self) -> PermissionSet {
        match self {
            Self::WebUser { permissions, .. } | Self::ClientCert { permissions, .. } => *permissions,
        }
    }

    /// Authentication mechanism name for audit records and `/api/v1/auth/me`.
    pub const fn auth_kind(&self) -> &'static str {
        match self {
            Self::WebUser { .. } => "web-session",
            Self::ClientCert { .. } => "mtls-cert",
        }
    }

    /// Compact actor string recorded in the audit log.
    pub fn actor_label(&self) -> String {
        match self {
            Self::WebUser { username, .. } => format!("web:{username}"),
            Self::ClientCert { cert_id, name, .. } => format!("cert:{name} ({cert_id})"),
        }
    }

    /// Verifies that this principal holds `required`, returning [`WebError::Forbidden`] otherwise.
    pub fn require(&self, required: Permission) -> Result<(), WebError> {
        if self.permissions().contains(required) {
            Ok(())
        } else {
            Err(WebError::Forbidden {
                actor: self.actor_label(),
                required,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_presets_and_individual_permissions() {
        assert_eq!(
            PermissionSet::parse_spec("viewer").unwrap(),
            PermissionSet::VIEWER
        );
        assert_eq!(
            PermissionSet::parse_spec("operator").unwrap(),
            PermissionSet::OPERATOR
        );
        assert_eq!(PermissionSet::parse_spec("full").unwrap(), PermissionSet::FULL);
        let custom = PermissionSet::parse_spec("read, devices, defense").unwrap();
        assert!(custom.contains(Permission::Read));
        assert!(custom.contains(Permission::Devices));
        assert!(custom.contains(Permission::Defense));
        assert!(!custom.contains(Permission::Policy));
        assert!(!custom.contains(Permission::Certs));
        assert_eq!(custom.to_csv(), "read,devices,defense");
    }

    #[test]
    fn rejects_empty_and_unknown_permissions() {
        let _err = PermissionSet::parse_spec("").unwrap_err();
        let _err = PermissionSet::parse_spec(" , ").unwrap_err();
        let _err = PermissionSet::parse_spec("root").unwrap_err();
        let _err = PermissionSet::from_bits(0x8000).unwrap_err();
    }

    #[test]
    fn principal_enforces_exact_permission() {
        let cert = Principal::ClientCert {
            cert_id: "adm-01".to_owned(),
            name: "my-iphone".to_owned(),
            spoke_name: Some("phone-stock".to_owned()),
            fingerprint: "AA11".to_owned(),
            permissions: PermissionSet::parse_spec("read,devices").unwrap(),
        };
        cert.require(Permission::Read).unwrap();
        cert.require(Permission::Devices).unwrap();
        let denied = cert.require(Permission::Policy).unwrap_err();
        assert!(
            matches!(
                denied,
                WebError::Forbidden {
                    required: Permission::Policy,
                    ..
                }
            ),
            "{denied:?}"
        );
    }

    proptest::proptest! {
        #[test]
        fn permission_set_bits_and_csv_roundtrip(mask in 1_u16..=0x00FF_u16) {
            let set = PermissionSet::from_bits(mask).unwrap();
            assert_eq!(set.bits(), mask);
            let parsed = PermissionSet::parse_spec(&set.to_csv()).unwrap();
            assert_eq!(parsed, set);
        }
    }
}
