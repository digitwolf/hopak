//! Durable SQLite store for `hopak-web` PKI state, web login accounts, issued iOS mTLS
//! certificates, and bounded administration audit logs.
//!
//! State lives inside a `0700` directory (default `/var/lib/hopak-web`) with `0600` database
//! permissions. Web passwords are stored strictly as Argon2id PHC hashes (never plaintext), and
//! issued client certificate private keys are never written to this database.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD, URL_SAFE_NO_PAD as B64_URL,
};
pub use hopak_admin::types::{AuditEntry, ClientCertRecord, WebUserRecord};
use hopak_pki::{
    AttestationLevel, CRL_REASON_SUPERSEDED, CertRole, HardwareRot, OsFamily, OsPosture, OsVersion,
    PosturePolicy, SecurityPosture, decode_pem_cert_chain_or_der, encode_pem as pki_encode_pem,
    extract_cert_spki, extract_leaf_claims,
};
use hopak_trust::seal::{
    self as hpkseal, NONCE_LEN as SEAL_NONCE_LEN, SALT_LEN as SEAL_SALT_LEN, SealPurpose, SealV2Context,
};
use hopak_trust::{Passphrase, SealParams};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::acme::{AcmeAccountKey, AcmeCertBundle};
use crate::error::WebError;
use crate::perms::PermissionSet;
use crate::pki::{
    AdminCa, DEFAULT_CRL_VALIDITY_SECS, EnrolledCertArtifact, IosEnrollTokenPayload, IssuedClientCert,
    MAX_CLIENT_CERT_DAYS, MIN_CLIENT_CERT_DAYS, RevokedCertEntry, SERVER_LIFETIME_SECS,
    SERVER_RENEW_BEFORE_EXPIRY_SECS, SERVER_ROTATION_SECS, ServerCertBundle, SignedWebCrl,
    encode_enroll_token, encode_serial_hex, render_qr_svg, unix_now, verify_leaf_cert,
};

/// Filename of the separate `0600` Hub Admin CA private key stored outside `web.db`.
pub const ADMIN_CA_KEY_FILENAME: &str = "admin-ca.key";
/// Filename of the separate `0600` ACME ES512 account private key stored outside `web.db`.
pub const ACME_ACCOUNT_KEY_FILENAME: &str = "acme-account.key";
/// Filename of the separate `0600` ACME server TLS private key stored outside `web.db`.
pub const ACME_SERVER_KEY_FILENAME: &str = "acme-server.key";
/// Default one-time CSR enrollment invite TTL (15 minutes in seconds).
pub const DEFAULT_CERT_INVITE_TTL_SECS: u64 = 15 * 60;
/// Maximum one-time CSR enrollment invite TTL (24 hours in seconds).
pub const MAX_CERT_INVITE_TTL_SECS: u64 = 24 * 3_600;

/// One-time `hpkadm2.` CSR enrollment invite created on the hub (zero client private keys).
pub struct CreatedCertInvite {
    /// One-time invite identifier (`inv-...`).
    pub invite_id: String,
    /// Human-readable device label.
    pub name: String,
    /// Optional mesh spoke name.
    pub spoke_name: Option<String>,
    /// Granted permissions encoded into the resulting client certificate.
    pub permissions: PermissionSet,
    /// Client certificate validity in days once redeemed.
    pub valid_days: u32,
    /// Invite expiration timestamp (Unix seconds).
    pub expires_at: u64,
    /// Portable `hpkadm2.<base64url(json)>` enrollment token (wiped on drop).
    pub enroll_token: Zeroizing<String>,
    /// SVG QR code of `enroll_token` (wiped on drop).
    pub qr_svg: Zeroizing<String>,
}

impl std::fmt::Debug for CreatedCertInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedCertInvite")
            .field("invite_id", &self.invite_id)
            .field("name", &self.name)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Extended client certificate summary including monotonic rotation epoch and persisted SPV
/// posture metadata (`rot_kind`, `os_posture`, `spv_level`) returned by `GET /api/v1/admin/certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertSummary {
    /// Core certificate metadata (`cert_id`, `name`, `permissions`, `not_after`, `revoked_at`, ...).
    #[serde(flatten)]
    pub record: ClientCertRecord,
    /// Monotonic permission/posture rotation epoch (`>= 1`).
    pub cert_epoch: u64,
    /// Persisted Hardware Root of Trust token (`tpm2`, `secure-enclave`, `strongbox`, ...), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rot_kind: Option<String>,
    /// Persisted OS posture claim (`<family>:<major.minor.patch>`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_posture: Option<String>,
    /// Persisted SPV attestation level (`self-reported`, `hardware-attested`, `measured-boot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spv_level: Option<String>,
}

/// Result of automatically revoking and re-issuing a client mTLS certificate after a permission
/// change ([`WebStore::rotate_client_cert_on_permission_change`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedClientCertResult {
    /// Updated client certificate record pointing to the freshly re-issued leaf (when SPKI was stored).
    pub record: ClientCertRecord,
    /// SHA-256 fingerprint of the superseded leaf certificate.
    pub previous_fingerprint: String,
    /// Uppercase hex serial of the superseded certificate added to the CRL (`CRLReason::Superseded`).
    pub revoked_serial_hex: Option<String>,
    /// Incremented monotonic `urn:hopak:epoch:` counter stamped into the re-issued certificate.
    pub new_epoch: u64,
    /// PEM-encoded replacement Tier-2 leaf certificate minted over the device's existing SPKI.
    pub reissued_cert_pem: Option<String>,
    /// Freshly signed RFC 5280 X.509 v2 CRL immediately invalidating the superseded serial.
    pub crl: SignedWebCrl,
}

/// Maximum accepted byte length for `<web_dir>/admin-ca.key` (ECDSA P-256 PKCS#8 DER is ~138 B).
const MAX_CA_KEY_BYTES: u64 = 4_096;

/// Maximum number of audit entries retained in SQLite so disk usage remains bounded.
const MAX_AUDIT_ROWS: i64 = 2_000;

/// Minimum length for a web administration password.
pub const MIN_PASSWORD_LEN: usize = 8;

/// Maximum length for a web administration password (prevents CPU `DoS` in Argon2id).
pub const MAX_PASSWORD_LEN: usize = 256;

/// Thread-safe handle to the `hopak-web` SQLite store.
///
/// The inner `std::sync::Mutex<Connection>` is locked only for brief SQLite statements (and heavy
/// Argon2id hashing runs outside the lock).
pub struct WebStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for WebStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

const WEB_DB_SCHEMA_SQL: &str = "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS pki_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 ca_cert_der BLOB NOT NULL,
                 ca_key_pkcs8 BLOB NOT NULL,
                 server_cert_der BLOB NOT NULL,
                 server_key_pkcs8 BLOB NOT NULL,
                 server_sans_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS web_users (
                 username TEXT PRIMARY KEY,
                 password_hash TEXT NOT NULL,
                 permissions INTEGER NOT NULL,
                 disabled INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS client_certs (
                 cert_id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 spoke_name TEXT,
                 fingerprint TEXT NOT NULL UNIQUE,
                 cert_serial BLOB,
                 permissions INTEGER NOT NULL,
                 issued_at INTEGER NOT NULL,
                 not_after INTEGER NOT NULL,
                 revoked_at INTEGER,
                 last_seen_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS crl_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 crl_number INTEGER NOT NULL,
                 this_update INTEGER NOT NULL,
                 next_update INTEGER NOT NULL,
                 entries_count INTEGER NOT NULL,
                 crl_der BLOB NOT NULL,
                 crl_pem TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 actor TEXT NOT NULL,
                 auth_kind TEXT NOT NULL,
                 action TEXT NOT NULL,
                 target TEXT NOT NULL,
                 outcome TEXT NOT NULL,
                 detail TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS cert_invites (
                 invite_id TEXT PRIMARY KEY,
                 secret_sha256 BLOB NOT NULL,
                 name TEXT NOT NULL,
                 spoke_name TEXT,
                 permissions INTEGER NOT NULL,
                 valid_days INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 redeemed_cert_id TEXT
             );
             CREATE TABLE IF NOT EXISTS acme_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 chain_pem TEXT NOT NULL,
                 domains_json TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 not_after INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS superseded_serials (
                 serial BLOB PRIMARY KEY,
                 cert_id TEXT NOT NULL,
                 revoked_at INTEGER NOT NULL,
                 reason INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS spv_policy (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 policy_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_client_certs_fp ON client_certs (fingerprint);";

impl WebStore {
    /// Opens or initializes `<dir>/web.db` with strict `0700`/`0600` filesystem permissions.
    pub fn open_dir(dir: &Path) -> Result<Self, WebError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|source| WebError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        let _ignore = fs::set_permissions(dir, Permissions::from_mode(0o700));
        let db_path = dir.join("web.db");
        let conn = Connection::open(&db_path).map_err(|source| WebError::Store {
            op: "opening web.db",
            source,
        })?;
        let _ignore = fs::set_permissions(&db_path, Permissions::from_mode(0o600));
        conn.execute_batch(WEB_DB_SCHEMA_SQL)
            .map_err(|source| WebError::Store {
                op: "initializing web.db schema",
                source,
            })?;
        ensure_client_cert_columns(&conn)?;
        Ok(Self {
            path: db_path,
            conn: Mutex::new(conn),
        })
    }

    /// Ensures the Hub Admin CA and server TLS certificate exist, automatically rotating the
    /// server certificate if the requested SANs changed, if it has reached the 90-day soft
    /// rotation age, or if it fails verification / has expired (360-day hard cutoff).
    pub fn ensure_pki(&self, desired_sans: &[String]) -> Result<(AdminCa, ServerCertBundle), WebError> {
        self.ensure_pki_at(desired_sans, unix_now())
    }

    /// Like [`Self::ensure_pki`], evaluated at an explicit Unix timestamp `now`.
    pub fn ensure_pki_at(
        &self,
        desired_sans: &[String],
        now: u64,
    ) -> Result<(AdminCa, ServerCertBundle), WebError> {
        let existing = self.load_pki()?;
        if let Some((ca, server)) = existing {
            let mut want = normalize_sans(desired_sans);
            let mut have = normalize_sans(&server.sans);
            want.sort();
            have.sort();
            let rotation_due = now.saturating_sub(server.issued_at) >= SERVER_ROTATION_SECS;
            let expires_at = server.issued_at.saturating_add(SERVER_LIFETIME_SECS);
            let within_renew_window = expires_at.saturating_sub(now) <= SERVER_RENEW_BEFORE_EXPIRY_SECS;
            let still_valid = verify_leaf_cert(
                &server.cert_der,
                &ca.cert_der,
                webpki::KeyUsage::server_auth(),
                now,
            )
            .is_ok();
            if want == have && !rotation_due && !within_renew_window && still_valid {
                return Ok((ca, server));
            }
            let refreshed = ca.issue_server_cert(desired_sans, now)?;
            self.save_pki(&ca, &refreshed, now)?;
            return Ok((ca, refreshed));
        }
        let ca = AdminCa::generate(now)?;
        let server = ca.issue_server_cert(desired_sans, now)?;
        self.save_pki(&ca, &server, now)?;
        Ok((ca, server))
    }

    /// Path to the separate `0600` Hub Admin CA private key file alongside `web.db`.
    pub fn ca_key_path(&self) -> PathBuf {
        self.path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(ADMIN_CA_KEY_FILENAME)
    }

    /// Loads the persisted Hub Admin CA and server certificate, if initialized.
    ///
    /// Reads the `AdminCa` private key from `<web_dir>/admin-ca.key` (`0600`, `O_NOFOLLOW`),
    /// transparently migrating any legacy key still stored in `web.db` into the separate key file
    /// and zeroing out the SQLite column. When `admin-ca.key` is sealed in `hpkseal` v2
    /// (`SealPurpose::WebAdminCa`), reads the passphrase from `HOPAK_WEB_CA_PASSPHRASE_FILE` unless
    /// supplied via [`Self::load_pki_with_passphrase`].
    pub fn load_pki(&self) -> Result<Option<(AdminCa, ServerCertBundle)>, WebError> {
        self.load_pki_with_passphrase(None)
    }

    /// Loads the persisted Hub Admin CA and server certificate, decrypting a sealed `admin-ca.key`
    /// (`SealPurpose::WebAdminCa`) with `ca_passphrase` (or `HOPAK_WEB_CA_PASSPHRASE_FILE` when
    /// `None`).
    pub fn load_pki_with_passphrase(
        &self,
        ca_passphrase: Option<&Passphrase>,
    ) -> Result<Option<(AdminCa, ServerCertBundle)>, WebError> {
        let row = {
            let guard = self.lock_conn()?;
            guard
                .query_row(
                    "SELECT ca_cert_der, ca_key_pkcs8, server_cert_der, server_key_pkcs8,
                            server_sans_json, updated_at
                     FROM pki_state WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                            row.get::<_, Vec<u8>>(2)?,
                            Zeroizing::new(row.get::<_, Vec<u8>>(3)?),
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|source| WebError::Store {
                    op: "loading PKI state",
                    source,
                })?
        };
        let Some((ca_cert, legacy_ca_key, srv_cert, srv_key, sans_json, updated_at)) = row else {
            return Ok(None);
        };
        let ca_key_path = self.ca_key_path();
        let raw_ca_key = if let Some(file_key) = read_secret_key_file(&ca_key_path)? {
            if !legacy_ca_key.is_empty() {
                let guard = self.lock_conn()?;
                let _cleared = guard.execute("UPDATE pki_state SET ca_key_pkcs8 = X'' WHERE id = 1", []);
            }
            file_key
        } else if !legacy_ca_key.is_empty() {
            // Migrate legacy SQLite-stored AdminCa private key out to dedicated 0600 key file
            // and scrub the SQLite column (with secure_delete=ON).
            write_secret_key_file_atomic(&ca_key_path, &legacy_ca_key)?;
            let guard = self.lock_conn()?;
            guard
                .execute("UPDATE pki_state SET ca_key_pkcs8 = X'' WHERE id = 1", [])
                .map_err(|source| WebError::Store {
                    op: "scrubbing migrated AdminCa key from web.db",
                    source,
                })?;
            legacy_ca_key
        } else {
            return Err(WebError::Io {
                path: ca_key_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "AdminCa private key file is missing",
                ),
            });
        };
        let ca_key = unseal_admin_ca_key_if_needed(&ca_key_path, raw_ca_key, ca_passphrase)?;
        let ca = AdminCa::from_der(ca_cert, ca_key.to_vec())?;
        let sans: Vec<String> = serde_json::from_str(&sans_json).unwrap_or_default();
        let server = ServerCertBundle {
            cert_der: srv_cert,
            key_pkcs8: srv_key,
            sans,
            issued_at: i64_to_u64(updated_at),
        };
        Ok(Some((ca, server)))
    }

    /// Seals `<web_dir>/admin-ca.key` at rest in `hpkseal` v2 (`SealPurpose::WebAdminCa`),
    /// replacing any plaintext PKCS#8 `admin-ca.key` atomically (`0600`).
    pub fn seal_admin_ca_key(&self, passphrase: &Passphrase, params: SealParams) -> Result<(), WebError> {
        let ca_key_path = self.ca_key_path();
        let Some(existing) = read_secret_key_file(&ca_key_path)? else {
            return Err(WebError::Io {
                path: ca_key_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "AdminCa private key file is missing; run `hopak web init` first",
                ),
            });
        };
        let pkcs8 = unseal_admin_ca_key_if_needed(&ca_key_path, existing, Some(passphrase))?;
        let mut salt = [0_u8; SEAL_SALT_LEN];
        let mut nonce = [0_u8; SEAL_NONCE_LEN];
        getrandom::fill(&mut salt).map_err(|_err| WebError::Crypto {
            what: "generating hpkseal v2 salt for AdminCa",
        })?;
        getrandom::fill(&mut nonce).map_err(|_err| WebError::Crypto {
            what: "generating hpkseal v2 nonce for AdminCa",
        })?;
        let sealed = hpkseal::seal_v2(
            passphrase,
            SealV2Context::software(SealPurpose::WebAdminCa, None),
            pkcs8.as_slice(),
            params,
            salt,
            nonce,
        )
        .map_err(|_err| WebError::Crypto {
            what: "sealing AdminCa private key in hpkseal v2",
        })?;
        write_secret_key_file_atomic(&ca_key_path, &sealed)
    }

    fn save_pki(&self, ca: &AdminCa, server: &ServerCertBundle, now: u64) -> Result<(), WebError> {
        // Persist AdminCa private key in a dedicated 0600 file outside web.db so database
        // snapshots, WAL files, and audit exports never contain the root AdminCa private key.
        // Preserve an already-sealed `admin-ca.key` (`hpkseal`) when rotating `server_cert_der`.
        let ca_key_path = self.ca_key_path();
        let keep_sealed = read_secret_key_file(&ca_key_path)?
            .is_some_and(|raw| raw.starts_with(b"hpkseal\x02") || raw.starts_with(b"hpkseal\x01"));
        if !keep_sealed {
            write_secret_key_file_atomic(&ca_key_path, ca.key_pkcs8.as_slice())?;
        }
        let sans_json = serde_json::to_string(&server.sans).unwrap_or_else(|_| "[]".to_owned());
        let guard = self.lock_conn()?;
        guard
            .execute(
                "INSERT INTO pki_state (id, ca_cert_der, ca_key_pkcs8, server_cert_der, server_key_pkcs8,
                                        server_sans_json, updated_at)
                 VALUES (1, ?1, X'', ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   ca_cert_der = excluded.ca_cert_der,
                   ca_key_pkcs8 = X'',
                   server_cert_der = excluded.server_cert_der,
                   server_key_pkcs8 = excluded.server_key_pkcs8,
                   server_sans_json = excluded.server_sans_json,
                   updated_at = excluded.updated_at",
                params![
                    ca.cert_der.as_slice(),
                    server.cert_der.as_slice(),
                    server.key_pkcs8.as_slice(),
                    sans_json,
                    u64_to_i64(now),
                ],
            )
            .map_err(|source| WebError::Store {
                op: "saving PKI state",
                source,
            })?;
        Ok(())
    }

    /// Creates a new web login user with an Argon2id-hashed password.
    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        permissions: PermissionSet,
    ) -> Result<WebUserRecord, WebError> {
        let name = validate_username(username)?;
        validate_password(password)?;
        if permissions.is_empty() {
            return Err(WebError::InvalidInput {
                message: "user must have at least one permission".to_owned(),
            });
        }
        let hash = hash_password(password)?;
        let now = unix_now();
        let guard = self.lock_conn()?;
        let exists: bool = guard
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM web_users WHERE username = ?1)",
                params![name],
                |row| row.get(0),
            )
            .map_err(|source| WebError::Store {
                op: "checking existing user",
                source,
            })?;
        if exists {
            return Err(WebError::Conflict {
                kind: "user",
                id: name.to_owned(),
            });
        }
        guard
            .execute(
                "INSERT INTO web_users
                    (username, password_hash, permissions, disabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 0, ?4, ?4)",
                params![
                    name,
                    hash.as_str(),
                    i64::from(permissions.bits()),
                    u64_to_i64(now)
                ],
            )
            .map_err(|source| WebError::Store {
                op: "creating user",
                source,
            })?;
        Ok(WebUserRecord {
            username: name.to_owned(),
            permissions,
            disabled: false,
            created_at: now,
            updated_at: now,
        })
    }

    /// Updates a user's password hash.
    pub fn set_user_password(&self, username: &str, new_password: &str) -> Result<(), WebError> {
        let name = validate_username(username)?;
        validate_password(new_password)?;
        let hash = hash_password(new_password)?;
        let now = unix_now();
        let guard = self.lock_conn()?;
        let changed = guard
            .execute(
                "UPDATE web_users
                 SET password_hash = ?1, updated_at = MAX(updated_at + 1, ?2)
                 WHERE username = ?3",
                params![hash.as_str(), u64_to_i64(now), name],
            )
            .map_err(|source| WebError::Store {
                op: "updating password",
                source,
            })?;
        if changed == 0 {
            return Err(WebError::NotFound {
                kind: "user",
                id: name.to_owned(),
            });
        }
        Ok(())
    }

    /// Updates a user's permissions and/or disabled state.
    pub fn update_user(
        &self,
        username: &str,
        permissions: Option<PermissionSet>,
        disabled: Option<bool>,
    ) -> Result<WebUserRecord, WebError> {
        let name = validate_username(username)?;
        if let Some(perms) = permissions
            && perms.is_empty()
        {
            return Err(WebError::InvalidInput {
                message: "user must have at least one permission".to_owned(),
            });
        }
        let now = unix_now();
        let guard = self.lock_conn()?;
        let existing = guard
            .query_row(
                "SELECT permissions, disabled, created_at, updated_at FROM web_users WHERE username = ?1",
                params![name],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|source| WebError::Store {
                op: "reading user for update",
                source,
            })?;
        let Some((cur_bits, cur_dis, created_at, cur_updated)) = existing else {
            return Err(WebError::NotFound {
                kind: "user",
                id: name.to_owned(),
            });
        };
        let next_perms = match permissions {
            Some(p) => p,
            None => PermissionSet::from_bits(u16::try_from(cur_bits).unwrap_or(0))?,
        };
        let next_dis = disabled.unwrap_or(cur_dis != 0);
        let next_updated = i64_to_u64(cur_updated).saturating_add(1).max(now);
        guard
            .execute(
                "UPDATE web_users SET permissions = ?1, disabled = ?2, updated_at = ?3 WHERE username = ?4",
                params![
                    i64::from(next_perms.bits()),
                    i64::from(next_dis),
                    u64_to_i64(next_updated),
                    name
                ],
            )
            .map_err(|source| WebError::Store {
                op: "updating user",
                source,
            })?;
        Ok(WebUserRecord {
            username: name.to_owned(),
            permissions: next_perms,
            disabled: next_dis,
            created_at: i64_to_u64(created_at),
            updated_at: next_updated,
        })
    }

    /// Removes a web login account.
    pub fn delete_user(&self, username: &str) -> Result<(), WebError> {
        let name = validate_username(username)?;
        let guard = self.lock_conn()?;
        let changed = guard
            .execute("DELETE FROM web_users WHERE username = ?1", params![name])
            .map_err(|source| WebError::Store {
                op: "deleting user",
                source,
            })?;
        if changed == 0 {
            return Err(WebError::NotFound {
                kind: "user",
                id: name.to_owned(),
            });
        }
        Ok(())
    }

    /// Looks up a single web login account by `username`.
    pub fn get_user(&self, username: &str) -> Result<Option<WebUserRecord>, WebError> {
        let trimmed = username.trim();
        let guard = self.lock_conn()?;
        let row = guard
            .query_row(
                "SELECT username, permissions, disabled, created_at, updated_at
                 FROM web_users WHERE username = ?1",
                params![trimmed],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|source| WebError::Store {
                op: "looking up user",
                source,
            })?;
        row.map(|(uname, bits, disabled, created_at, updated_at)| {
            let permissions = PermissionSet::from_bits(u16::try_from(bits).unwrap_or(0))?;
            Ok(WebUserRecord {
                username: uname,
                permissions,
                disabled: disabled != 0,
                created_at: i64_to_u64(created_at),
                updated_at: i64_to_u64(updated_at),
            })
        })
        .transpose()
    }

    /// Lists all web login accounts in deterministic username order.
    pub fn list_users(&self) -> Result<Vec<WebUserRecord>, WebError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard
            .prepare(
                "SELECT username, permissions, disabled, created_at, updated_at
                 FROM web_users ORDER BY username ASC",
            )
            .map_err(|source| WebError::Store {
                op: "preparing list_users",
                source,
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|source| WebError::Store {
                op: "querying list_users",
                source,
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (username, bits, disabled, created_at, updated_at) =
                item.map_err(|source| WebError::Store {
                    op: "reading user row",
                    source,
                })?;
            let permissions = PermissionSet::from_bits(u16::try_from(bits).unwrap_or(0))?;
            out.push(WebUserRecord {
                username,
                permissions,
                disabled: disabled != 0,
                created_at: i64_to_u64(created_at),
                updated_at: i64_to_u64(updated_at),
            });
        }
        Ok(out)
    }

    /// Authenticates a web username and password with Argon2id.
    ///
    /// Runs Argon2id verification outside the SQLite mutex so concurrent requests never block.
    pub fn verify_user_login(&self, username: &str, password: &str) -> Result<WebUserRecord, WebError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err(WebError::Unauthorized {
                reason: "invalid username or password",
            });
        }
        let trimmed = username.trim();
        let row = {
            let guard = self.lock_conn()?;
            guard
                .query_row(
                    "SELECT username, password_hash, permissions, disabled, created_at, updated_at
                     FROM web_users WHERE username = ?1",
                    params![trimmed],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|source| WebError::Store {
                    op: "loading user for login",
                    source,
                })?
        };
        let Some((uname, phc, bits, disabled, created_at, updated_at)) = row else {
            // Equalize response latency for unknown usernames by running the exact same Argon2id
            // work factor against a dummy PHC digest before rejecting.
            let _dummy = verify_password(password, dummy_password_phc());
            return Err(WebError::Unauthorized {
                reason: "invalid username or password",
            });
        };
        let phc = Zeroizing::new(phc);
        let password_ok = verify_password(password, &phc);
        if disabled != 0 || !password_ok {
            return Err(WebError::Unauthorized {
                reason: "invalid username or password",
            });
        }
        let permissions = PermissionSet::from_bits(u16::try_from(bits).unwrap_or(0))?;
        Ok(WebUserRecord {
            username: uname,
            permissions,
            disabled: false,
            created_at: i64_to_u64(created_at),
            updated_at: i64_to_u64(updated_at),
        })
    }

    /// Records the public metadata of an issued client mTLS certificate (never its private key).
    pub fn record_client_cert(&self, issued: &IssuedClientCert) -> Result<ClientCertRecord, WebError> {
        let spki_der = extract_cert_spki(&issued.cert_der).unwrap_or_default();
        let posture = extract_leaf_claims(&issued.cert_der)
            .ok()
            .and_then(|claims| claims.posture);
        let (rot_kind, os_posture, spv_level, attestation_digest) = encode_stored_posture(posture.as_ref());
        let guard = self.lock_conn()?;
        guard
            .execute(
                "INSERT INTO client_certs
                    (cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                     not_after, revoked_at, last_seen_at, spki_der, cert_epoch, rotated_cert_pem,
                     rot_kind, os_posture, spv_level, attestation_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9, 1, NULL, ?10, ?11, ?12, ?13)",
                params![
                    issued.cert_id,
                    issued.name,
                    issued.spoke_name,
                    issued.fingerprint,
                    issued.cert_serial.as_slice(),
                    i64::from(issued.permissions.bits()),
                    u64_to_i64(issued.issued_at),
                    u64_to_i64(issued.not_after),
                    spki_der.as_slice(),
                    rot_kind,
                    os_posture,
                    spv_level,
                    attestation_digest,
                ],
            )
            .map_err(|source| WebError::Store {
                op: "recording client certificate",
                source,
            })?;
        Ok(ClientCertRecord {
            cert_id: issued.cert_id.clone(),
            name: issued.name.clone(),
            spoke_name: issued.spoke_name.clone(),
            fingerprint: issued.fingerprint.clone(),
            cert_serial_hex: Some(encode_serial_hex(&issued.cert_serial)),
            permissions: issued.permissions,
            issued_at: issued.issued_at,
            not_after: issued.not_after,
            revoked_at: None,
            last_seen_at: None,
        })
    }

    /// Persists verified SPV posture metadata (`rot_kind`, `os_posture`, `spv_level`, and optional
    /// `attestation_digest`) for an active client certificate so subsequent rotations preserve it.
    pub fn set_client_cert_posture(&self, cert_id: &str, posture: &SecurityPosture) -> Result<(), WebError> {
        let (rot_kind, os_posture, spv_level, attestation_digest) = encode_stored_posture(Some(posture));
        let guard = self.lock_conn()?;
        let changed = guard
            .execute(
                "UPDATE client_certs
                 SET rot_kind = ?1, os_posture = ?2, spv_level = ?3, attestation_digest = ?4
                 WHERE cert_id = ?5",
                params![rot_kind, os_posture, spv_level, attestation_digest, cert_id],
            )
            .map_err(|source| WebError::Store {
                op: "persisting client certificate SPV posture",
                source,
            })?;
        if changed == 0 {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: cert_id.to_owned(),
            });
        }
        Ok(())
    }

    /// Loads the stored SPV [`SecurityPosture`] metadata for `cert_id`, if recorded.
    pub fn get_client_cert_posture(&self, cert_id: &str) -> Result<Option<SecurityPosture>, WebError> {
        let guard = self.lock_conn()?;
        let row = guard
            .query_row(
                "SELECT cert_epoch, rot_kind, os_posture, spv_level, attestation_digest
                 FROM client_certs WHERE cert_id = ?1",
                params![cert_id],
                |row| {
                    Ok(StoredPostureRow {
                        epoch: row.get(0)?,
                        rot_kind: row.get(1)?,
                        os_posture: row.get(2)?,
                        spv_level: row.get(3)?,
                        attestation_digest: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|source| WebError::Store {
                op: "loading client certificate SPV posture",
                source,
            })?;
        let Some(stored) = row else {
            return Ok(None);
        };
        decode_stored_posture(
            stored.rot_kind.as_deref(),
            stored.os_posture.as_deref(),
            stored.spv_level.as_deref(),
            stored.attestation_digest.as_deref(),
            i64_to_u64(stored.epoch).max(1),
        )
    }

    /// Looks up a registered client certificate by `cert_id` or unambiguous `name` (preferring active ones).
    ///
    /// Returns [`WebError::Conflict`] if `id_or_name` matches multiple active certificates by
    /// `name` so callers must specify an exact `cert_id` (`adm-...`).
    pub fn get_client_cert(&self, id_or_name: &str) -> Result<Option<ClientCertRecord>, WebError> {
        let guard = self.lock_conn()?;
        resolve_unique_client_cert(&guard, id_or_name.trim(), false)
    }

    /// Looks up a client certificate by its SHA-256 fingerprint, rejecting revoked, superseded, or
    /// expired certs immediately on every request, and updates `last_seen_at`.
    pub fn authenticate_client_cert(
        &self,
        fingerprint: &str,
        now_unix: u64,
    ) -> Result<ClientCertRecord, WebError> {
        self.authenticate_client_cert_inner(fingerprint, None, now_unix)
    }

    /// Looks up a client certificate by its SHA-256 fingerprint and presented X.509 serial,
    /// rejecting revoked, superseded (even over already-open HTTP/1.1 keep-alive connections),
    /// serial-mismatched, or expired certs, and updates `last_seen_at`.
    pub fn authenticate_client_cert_with_serial(
        &self,
        fingerprint: &str,
        presented_serial: &[u8],
        now_unix: u64,
    ) -> Result<ClientCertRecord, WebError> {
        self.authenticate_client_cert_inner(fingerprint, Some(presented_serial), now_unix)
    }

    fn authenticate_client_cert_inner(
        &self,
        fingerprint: &str,
        presented_serial: Option<&[u8]>,
        now_unix: u64,
    ) -> Result<ClientCertRecord, WebError> {
        let guard = self.lock_conn()?;
        if let Some(serial) = presented_serial {
            if serial.is_empty() {
                return Err(WebError::Unauthorized {
                    reason: "client certificate serial is missing",
                });
            }
            if is_serial_superseded(&guard, serial)? {
                return Err(WebError::Unauthorized {
                    reason: "client certificate has been superseded by rotation",
                });
            }
        }
        let row = guard
            .query_row(
                "SELECT cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                        not_after, revoked_at, last_seen_at
                 FROM client_certs WHERE fingerprint = ?1",
                params![fingerprint],
                row_to_cert_tuple,
            )
            .optional()
            .map_err(|source| WebError::Store {
                op: "looking up client certificate",
                source,
            })?;
        let Some(raw) = row else {
            return Err(WebError::Unauthorized {
                reason: "client certificate is not registered on this hub",
            });
        };
        let row_serial = raw.4.clone();
        let mut rec = decode_cert_tuple(raw)?;
        if rec.revoked_at.is_some() {
            return Err(WebError::Unauthorized {
                reason: "client certificate has been revoked",
            });
        }
        if let Some(db_serial) = row_serial.as_deref()
            && !db_serial.is_empty()
        {
            if is_serial_superseded(&guard, db_serial)? {
                return Err(WebError::Unauthorized {
                    reason: "client certificate has been superseded by rotation",
                });
            }
            if let Some(pres) = presented_serial
                && pres != db_serial
            {
                return Err(WebError::Unauthorized {
                    reason: "client certificate serial does not match registered record",
                });
            }
        }
        if now_unix > rec.not_after {
            return Err(WebError::Unauthorized {
                reason: "client certificate has expired",
            });
        }
        let _ignore = guard.execute(
            "UPDATE client_certs SET last_seen_at = ?1 WHERE cert_id = ?2",
            params![u64_to_i64(now_unix), rec.cert_id],
        );
        rec.last_seen_at = Some(now_unix);
        Ok(rec)
    }

    /// Updates a single registered client certificate's granted permissions live (takes effect immediately).
    pub fn update_client_cert_permissions(
        &self,
        id_or_name: &str,
        permissions: PermissionSet,
    ) -> Result<ClientCertRecord, WebError> {
        if permissions.is_empty() {
            return Err(WebError::InvalidInput {
                message: "certificate must retain at least one permission; revoke it instead".to_owned(),
            });
        }
        let key = id_or_name.trim();
        let guard = self.lock_conn()?;
        let Some(mut target) = resolve_unique_client_cert(&guard, key, true)? else {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: id_or_name.to_owned(),
            });
        };
        let changed = guard
            .execute(
                "UPDATE client_certs SET permissions = ?1
                 WHERE cert_id = ?2 AND revoked_at IS NULL",
                params![i64::from(permissions.bits()), target.cert_id],
            )
            .map_err(|source| WebError::Store {
                op: "updating client certificate permissions",
                source,
            })?;
        if changed == 0 {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: id_or_name.to_owned(),
            });
        }
        target.permissions = permissions;
        Ok(target)
    }

    /// Updates a client certificate's permissions AND atomically revokes the superseded serial
    /// (`CRLReason::Superseded = 4`), increments `cert_epoch`, re-issues a replacement Tier-2 leaf
    /// certificate over the enrolled device's stored SPKI (preserving any persisted SPV posture),
    /// and signs a fresh RFC 5280 X.509 v2 CRL under `ca` inside a `BEGIN IMMEDIATE` transaction.
    ///
    /// Rejects in-place rotation when `spki_der` is empty (pre-migration legacy row) so an open
    /// keep-alive connection cannot continue authenticating with stale certificate claims; callers
    /// must revoke and re-enroll via a fresh `hpkadm2.` CSR invite instead.
    pub fn rotate_client_cert_on_permission_change(
        &self,
        ca: &AdminCa,
        id_or_name: &str,
        permissions: PermissionSet,
        now_unix: u64,
    ) -> Result<RotatedClientCertResult, WebError> {
        if permissions.is_empty() {
            return Err(WebError::InvalidInput {
                message: "certificate must retain at least one permission; revoke it instead".to_owned(),
            });
        }
        let key = id_or_name.trim();
        let (mut target, meta) = self.load_rotation_meta(key, id_or_name)?;

        if meta.spki_der.is_empty() {
            return Err(WebError::InvalidInput {
                message:
                    "certificate has no stored SPKI; revoke and re-enroll via hpkadm2 CSR invite instead"
                        .to_owned(),
            });
        }

        let previous_fingerprint = target.fingerprint.clone();
        let new_epoch = meta.prev_epoch.saturating_add(1);
        let preserved_posture = decode_stored_posture(
            meta.rot_kind.as_deref(),
            meta.os_posture.as_deref(),
            meta.spv_level.as_deref(),
            meta.attestation_digest.as_deref(),
            new_epoch,
        )?;
        let remaining_secs = target.not_after.saturating_sub(now_unix);
        let valid_days = u32::try_from(remaining_secs.div_ceil(86_400))
            .unwrap_or(crate::pki::DEFAULT_CLIENT_CERT_DAYS)
            .clamp(crate::pki::MIN_CLIENT_CERT_DAYS, crate::pki::MAX_CLIENT_CERT_DAYS);

        let reissued = ca.reissue_client_cert_for_spki(
            &meta.spki_der,
            &target.cert_id,
            &target.name,
            target.spoke_name.as_deref(),
            permissions,
            new_epoch,
            preserved_posture.as_ref(),
            valid_days,
            now_unix,
        )?;

        let crl = self.persist_rotated_client_cert(
            ca,
            &mut target,
            &meta.prev_serial,
            permissions,
            new_epoch,
            &reissued,
            now_unix,
        )?;

        Ok(RotatedClientCertResult {
            record: target,
            previous_fingerprint,
            revoked_serial_hex: (!meta.prev_serial.is_empty()).then(|| encode_serial_hex(&meta.prev_serial)),
            new_epoch,
            reissued_cert_pem: Some(reissued.cert_pem),
            crl,
        })
    }

    fn load_rotation_meta(
        &self,
        key: &str,
        raw_id: &str,
    ) -> Result<(ClientCertRecord, StoredRotationMeta), WebError> {
        let guard = self.lock_conn()?;
        let Some(rec) = resolve_unique_client_cert(&guard, key, true)? else {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: raw_id.to_owned(),
            });
        };
        let meta = guard
            .query_row(
                "SELECT cert_serial, spki_der, cert_epoch, rot_kind, os_posture, spv_level,
                        attestation_digest
                 FROM client_certs WHERE cert_id = ?1",
                params![rec.cert_id],
                |row| {
                    Ok(StoredRotationMeta {
                        prev_serial: row.get::<_, Option<Vec<u8>>>(0)?.unwrap_or_default(),
                        spki_der: row.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
                        prev_epoch: i64_to_u64(row.get::<_, i64>(2)?).max(1),
                        rot_kind: row.get(3)?,
                        os_posture: row.get(4)?,
                        spv_level: row.get(5)?,
                        attestation_digest: row.get(6)?,
                    })
                },
            )
            .map_err(|source| WebError::Store {
                op: "loading client certificate SPKI, epoch, and SPV posture",
                source,
            })?;
        Ok((rec, meta))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic rotation updates superseded_serials, client_certs, and crl_state together"
    )]
    fn persist_rotated_client_cert(
        &self,
        ca: &AdminCa,
        target: &mut ClientCertRecord,
        prev_serial: &[u8],
        permissions: PermissionSet,
        new_epoch: u64,
        artifact: &EnrolledCertArtifact,
        now_unix: u64,
    ) -> Result<SignedWebCrl, WebError> {
        let mut guard = self.lock_conn()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| WebError::Store {
                op: "starting rotated client certificate transaction",
                source,
            })?;
        if !prev_serial.is_empty() {
            let _inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO superseded_serials (serial, cert_id, revoked_at, reason)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        prev_serial,
                        target.cert_id,
                        u64_to_i64(now_unix),
                        i64::from(CRL_REASON_SUPERSEDED),
                    ],
                )
                .map_err(|source| WebError::Store {
                    op: "recording superseded certificate serial",
                    source,
                })?;
        }
        let changed = tx
            .execute(
                "UPDATE client_certs
                 SET permissions = ?1, fingerprint = ?2, cert_serial = ?3,
                     issued_at = ?4, not_after = ?5, cert_epoch = ?6, rotated_cert_pem = ?7
                 WHERE cert_id = ?8 AND revoked_at IS NULL",
                params![
                    i64::from(permissions.bits()),
                    artifact.fingerprint,
                    artifact.cert_serial.as_slice(),
                    u64_to_i64(artifact.issued_at),
                    u64_to_i64(artifact.not_after),
                    u64_to_i64(new_epoch),
                    artifact.cert_pem,
                    target.cert_id,
                ],
            )
            .map_err(|source| WebError::Store {
                op: "updating rotated client certificate",
                source,
            })?;
        if changed == 0 {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: target.cert_id.clone(),
            });
        }
        let crl = rebuild_crl_on_conn(&tx, ca, DEFAULT_CRL_VALIDITY_SECS, now_unix)?;
        tx.commit().map_err(|source| WebError::Store {
            op: "committing rotated client certificate transaction",
            source,
        })?;

        target.fingerprint.clone_from(&artifact.fingerprint);
        target.cert_serial_hex = Some(encode_serial_hex(&artifact.cert_serial));
        target.issued_at = artifact.issued_at;
        target.not_after = artifact.not_after;
        target.permissions = permissions;
        Ok(crl)
    }

    /// Immediately revokes a client mTLS certificate by `cert_id` or unambiguous `name`.
    pub fn revoke_client_cert(&self, id_or_name: &str) -> Result<ClientCertRecord, WebError> {
        let now = unix_now();
        let key = id_or_name.trim();
        let guard = self.lock_conn()?;
        let Some(mut rec) = resolve_unique_client_cert(&guard, key, false)? else {
            return Err(WebError::NotFound {
                kind: "certificate",
                id: key.to_owned(),
            });
        };
        if rec.revoked_at.is_none() {
            guard
                .execute(
                    "UPDATE client_certs SET revoked_at = ?1 WHERE cert_id = ?2",
                    params![u64_to_i64(now), rec.cert_id],
                )
                .map_err(|source| WebError::Store {
                    op: "revoking client certificate",
                    source,
                })?;
            rec.revoked_at = Some(now);
        }
        Ok(rec)
    }

    /// Revokes a client mTLS certificate and immediately signs and persists an updated RFC 5280
    /// X.509 v2 CRL under `ca`.
    pub fn revoke_client_cert_and_rebuild_crl(
        &self,
        ca: &AdminCa,
        id_or_name: &str,
    ) -> Result<(ClientCertRecord, SignedWebCrl), WebError> {
        let rec = self.revoke_client_cert(id_or_name)?;
        let crl = self.rebuild_crl(ca, DEFAULT_CRL_VALIDITY_SECS)?;
        Ok((rec, crl))
    }

    /// Loads the latest persisted RFC 5280 X.509 v2 CRL, if one has been generated.
    pub fn load_crl(&self) -> Result<Option<SignedWebCrl>, WebError> {
        let guard = self.lock_conn()?;
        let row = guard
            .query_row(
                "SELECT crl_number, this_update, next_update, entries_count, crl_der, crl_pem
                 FROM crl_state WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|source| WebError::Store {
                op: "loading CRL state",
                source,
            })?;
        Ok(row.map(
            |(crl_number, this_update, next_update, entries_count, crl_der, crl_pem)| SignedWebCrl {
                crl_number: i64_to_u64(crl_number),
                this_update: i64_to_u64(this_update),
                next_update: i64_to_u64(next_update),
                entries_count: usize::try_from(entries_count).unwrap_or(0),
                crl_der,
                crl_pem,
            },
        ))
    }

    /// Returns a fresh RFC 5280 X.509 v2 CRL, automatically signing a new one if none is persisted
    /// or if the existing CRL has passed `next_update`.
    pub fn ensure_crl(&self, ca: &AdminCa) -> Result<SignedWebCrl, WebError> {
        let now = unix_now();
        if let Some(existing) = self.load_crl()?
            && now < existing.next_update
        {
            return Ok(existing);
        }
        self.rebuild_crl(ca, DEFAULT_CRL_VALIDITY_SECS)
    }

    /// Re-signs and persists a fresh RFC 5280 X.509 v2 CRL containing every revoked client
    /// certificate with a stored X.509 serial number, incrementing `cRLNumber` monotonically.
    pub fn rebuild_crl(&self, ca: &AdminCa, validity_secs: u64) -> Result<SignedWebCrl, WebError> {
        self.rebuild_crl_at(ca, validity_secs, unix_now())
    }

    /// Like [`Self::rebuild_crl`], evaluated at an explicit Unix timestamp `now`.
    pub fn rebuild_crl_at(
        &self,
        ca: &AdminCa,
        validity_secs: u64,
        now: u64,
    ) -> Result<SignedWebCrl, WebError> {
        let mut guard = self.lock_conn()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| WebError::Store {
                op: "starting CRL rebuild transaction",
                source,
            })?;
        let crl = rebuild_crl_on_conn(&tx, ca, validity_secs, now)?;
        tx.commit().map_err(|source| WebError::Store {
            op: "committing CRL rebuild transaction",
            source,
        })?;
        Ok(crl)
    }

    /// Returns the number of revoked and superseded client certificate serials tracked for CRLs.
    pub fn revoked_serial_count(&self) -> Result<usize, WebError> {
        let guard = self.lock_conn()?;
        let revoked_certs: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM client_certs
                 WHERE revoked_at IS NOT NULL AND cert_serial IS NOT NULL AND length(cert_serial) > 0",
                [],
                |row| row.get(0),
            )
            .map_err(|source| WebError::Store {
                op: "counting revoked client certificates",
                source,
            })?;
        let superseded: i64 = guard
            .query_row("SELECT COUNT(*) FROM superseded_serials", [], |row| row.get(0))
            .map_err(|source| WebError::Store {
                op: "counting superseded certificate serials",
                source,
            })?;
        Ok(usize::try_from(revoked_certs.saturating_add(superseded)).unwrap_or(0))
    }

    /// Lists all registered client certificates (active first, newest first).
    pub fn list_client_certs(&self) -> Result<Vec<ClientCertRecord>, WebError> {
        let summaries = self.list_client_certs_with_metadata()?;
        Ok(summaries.into_iter().map(|s| s.record).collect())
    }

    /// Lists all registered client certificates together with their monotonic `cert_epoch` and
    /// persisted SPV posture fields (`rot_kind`, `os_posture`, `spv_level`).
    pub fn list_client_certs_with_metadata(&self) -> Result<Vec<ClientCertSummary>, WebError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard
            .prepare(
                "SELECT cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                        not_after, revoked_at, last_seen_at, cert_epoch, rot_kind, os_posture, spv_level
                 FROM client_certs
                 ORDER BY revoked_at IS NOT NULL ASC, issued_at DESC, cert_id ASC",
            )
            .map_err(|source| WebError::Store {
                op: "preparing list_client_certs_with_metadata",
                source,
            })?;
        let rows = stmt
            .query_map([], |row| {
                let base = row_to_cert_tuple(row)?;
                let epoch = row.get::<_, i64>(10)?;
                let rot_kind = row.get::<_, Option<String>>(11)?;
                let os_posture = row.get::<_, Option<String>>(12)?;
                let spv_level = row.get::<_, Option<String>>(13)?;
                Ok((base, epoch, rot_kind, os_posture, spv_level))
            })
            .map_err(|source| WebError::Store {
                op: "querying list_client_certs_with_metadata",
                source,
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (raw, epoch, rot_kind, os_posture, spv_level) = item.map_err(|source| WebError::Store {
                op: "reading client_certs metadata row",
                source,
            })?;
            out.push(ClientCertSummary {
                record: decode_cert_tuple(raw)?,
                cert_epoch: i64_to_u64(epoch).max(1),
                rot_kind,
                os_posture,
                spv_level,
            });
        }
        Ok(out)
    }

    /// Appends a bounded audit log entry and prunes old entries past the retention cap (2,000 rows).
    pub fn record_audit(
        &self,
        actor: &str,
        auth_kind: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &str,
    ) {
        let now = unix_now();
        let detail_bounded: String = detail.chars().take(240).collect();
        let Ok(guard) = self.lock_conn() else {
            return;
        };
        let _ignore = guard.execute(
            "INSERT INTO audit_log (ts, actor, auth_kind, action, target, outcome, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                u64_to_i64(now),
                actor,
                auth_kind,
                action,
                target,
                outcome,
                detail_bounded,
            ],
        );
        let _ignore = guard.execute(
            "DELETE FROM audit_log WHERE id NOT IN (
                SELECT id FROM audit_log ORDER BY id DESC LIMIT ?1
             )",
            params![MAX_AUDIT_ROWS],
        );
    }

    /// Returns the most recent `limit` audit log entries (capped at 500).
    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, WebError> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let guard = self.lock_conn()?;
        let mut stmt = guard
            .prepare(
                "SELECT id, ts, actor, auth_kind, action, target, outcome, detail
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|source| WebError::Store {
                op: "preparing list_audit",
                source,
            })?;
        let rows = stmt
            .query_map(params![capped], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    ts: i64_to_u64(row.get::<_, i64>(1)?),
                    actor: row.get(2)?,
                    auth_kind: row.get(3)?,
                    action: row.get(4)?,
                    target: row.get(5)?,
                    outcome: row.get(6)?,
                    detail: row.get(7)?,
                })
            })
            .map_err(|source| WebError::Store {
                op: "querying list_audit",
                source,
            })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|source| WebError::Store {
                op: "reading audit row",
                source,
            })?);
        }
        Ok(out)
    }

    /// Creates a one-time `hpkadm2.` CSR enrollment invite storing only `SHA-256(secret)` in SQLite.
    #[expect(
        clippy::too_many_arguments,
        reason = "invite creation binds CA, subject metadata, permissions, TTLs, and clock explicitly"
    )]
    pub fn create_cert_invite(
        &self,
        ca: &AdminCa,
        name: &str,
        spoke_name: Option<&str>,
        permissions: PermissionSet,
        valid_days: u32,
        ttl_secs: u64,
        hub_url: &str,
        now: u64,
    ) -> Result<CreatedCertInvite, WebError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 64 {
            return Err(WebError::InvalidInput {
                message: "certificate name must be 1 to 64 characters".to_owned(),
            });
        }
        if permissions.is_empty() {
            return Err(WebError::InvalidInput {
                message: "certificate invite must grant at least one permission".to_owned(),
            });
        }
        if !(MIN_CLIENT_CERT_DAYS..=MAX_CLIENT_CERT_DAYS).contains(&valid_days) {
            return Err(WebError::InvalidInput {
                message: format!(
                    "validity must be between {MIN_CLIENT_CERT_DAYS} and {MAX_CLIENT_CERT_DAYS} days"
                ),
            });
        }
        if !(60..=MAX_CERT_INVITE_TTL_SECS).contains(&ttl_secs) {
            return Err(WebError::InvalidInput {
                message: format!("invite TTL must be between 60 and {MAX_CERT_INVITE_TTL_SECS} seconds"),
            });
        }
        let hub_trimmed = hub_url.trim().trim_end_matches('/');
        if !hub_trimmed.starts_with("https://") {
            return Err(WebError::InvalidInput {
                message: "hub_url must start with https://".to_owned(),
            });
        }

        let mut id_bytes = [0_u8; 8];
        getrandom::fill(&mut id_bytes).map_err(|_err| WebError::Crypto {
            what: "generating enrollment invite id",
        })?;
        let mut invite_id = String::from("inv-");
        for b in id_bytes {
            use std::fmt::Write as _;
            let _infallible = write!(invite_id, "{b:02x}");
        }

        let mut raw_secret = Zeroizing::new([0_u8; 32]);
        getrandom::fill(raw_secret.as_mut_slice()).map_err(|_err| WebError::Crypto {
            what: "generating enrollment invite secret",
        })?;
        let secret_b64 = Zeroizing::new(B64_URL.encode(raw_secret.as_slice()));
        let secret_hash = Sha256::digest(secret_b64.as_bytes());
        let expires_at = now.saturating_add(ttl_secs);
        let spoke_opt = spoke_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let guard = self.lock_conn()?;
        guard
            .execute(
                "INSERT INTO cert_invites
                    (invite_id, secret_sha256, name, spoke_name, permissions, valid_days,
                     created_at, expires_at, redeemed_cert_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
                params![
                    invite_id,
                    secret_hash.as_slice(),
                    trimmed_name,
                    spoke_opt,
                    i64::from(permissions.bits()),
                    i64::from(valid_days),
                    u64_to_i64(now),
                    u64_to_i64(expires_at),
                ],
            )
            .map_err(|source| WebError::Store {
                op: "inserting cert_invite",
                source,
            })?;
        drop(guard);

        let payload = IosEnrollTokenPayload {
            v: 2,
            hub_url: hub_trimmed.to_owned(),
            invite_id: invite_id.clone(),
            secret: Zeroizing::new(secret_b64.as_str().to_owned()),
            name: trimmed_name.to_owned(),
            spoke_name: None,
            permissions: Vec::new(),
            expires_at: 0,
            ca_fingerprint: ca.fingerprint(),
            ca_cert_der: B64_STD.encode(&ca.cert_der),
        };
        let enroll_token = encode_enroll_token(&payload)?;
        let qr_svg = Zeroizing::new(render_qr_svg(&enroll_token)?);

        Ok(CreatedCertInvite {
            invite_id,
            name: trimmed_name.to_owned(),
            spoke_name: spoke_opt,
            permissions,
            valid_days,
            expires_at,
            enroll_token,
            qr_svg,
        })
    }

    fn verify_pending_cert_invite(
        &self,
        trimmed_id: &str,
        secret: &str,
        now: u64,
    ) -> Result<(String, Option<String>, PermissionSet, u32), WebError> {
        let row = {
            let guard = self.lock_conn()?;
            guard
                .query_row(
                    "SELECT secret_sha256, name, spoke_name, permissions, valid_days, expires_at,
                            redeemed_cert_id
                     FROM cert_invites WHERE invite_id = ?1",
                    params![trimmed_id],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, Option<String>>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(|source| WebError::Store {
                    op: "loading cert_invite",
                    source,
                })?
        };
        let Some((expected_hash, name, spoke_name, bits, valid_days, expires_at, redeemed)) = row else {
            return Err(WebError::Unauthorized {
                reason: "invalid or expired enrollment token",
            });
        };
        if redeemed.is_some() || now > i64_to_u64(expires_at) {
            return Err(WebError::Unauthorized {
                reason: "enrollment token has expired or already been used",
            });
        }
        let candidate_hash = Sha256::digest(secret.trim().as_bytes());
        if expected_hash.len() != candidate_hash.len() {
            return Err(WebError::Unauthorized {
                reason: "invalid or expired enrollment token",
            });
        }
        let mut diff = 0_u8;
        for (&a, &b) in expected_hash.iter().zip(candidate_hash.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(WebError::Unauthorized {
                reason: "invalid or expired enrollment token",
            });
        }
        let permissions = PermissionSet::from_bits(u16::try_from(bits).unwrap_or(0))?;
        let days = u32::try_from(valid_days).unwrap_or(90);
        Ok((name, spoke_name, permissions, days))
    }

    /// Atomically verifies and consumes a one-time `hpkadm2.` invite + client PKCS#10 CSR,
    /// recording and returning the signed client certificate (with zero client private keys).
    pub fn redeem_cert_invite_with_csr(
        &self,
        ca: &AdminCa,
        invite_id: &str,
        secret: &str,
        csr_pem_or_der: &[u8],
        now: u64,
    ) -> Result<(ClientCertRecord, EnrolledCertArtifact), WebError> {
        self.redeem_cert_invite_with_csr_and_posture(ca, invite_id, secret, csr_pem_or_der, None, now)
    }

    /// Like [`Self::redeem_cert_invite_with_csr`], additionally stamping and persisting an attested
    /// [`SecurityPosture`] into both the issued client leaf certificate and `client_certs`.
    pub fn redeem_cert_invite_with_csr_and_posture(
        &self,
        ca: &AdminCa,
        invite_id: &str,
        secret: &str,
        csr_pem_or_der: &[u8],
        posture: Option<&SecurityPosture>,
        now: u64,
    ) -> Result<(ClientCertRecord, EnrolledCertArtifact), WebError> {
        let trimmed_id = invite_id.trim();
        let (name, spoke_name, permissions, days) =
            self.verify_pending_cert_invite(trimmed_id, secret, now)?;
        let artifact = ca.issue_client_cert_from_csr_with_posture(
            csr_pem_or_der,
            &name,
            spoke_name.as_deref(),
            permissions,
            posture,
            days,
            now,
        )?;

        let spki_der = extract_cert_spki(&artifact.cert_der).unwrap_or_default();
        let effective_posture = posture.cloned().or_else(|| {
            extract_leaf_claims(&artifact.cert_der)
                .ok()
                .and_then(|c| c.posture)
        });
        let (rot_kind, os_posture, spv_level, attestation_digest) =
            encode_stored_posture(effective_posture.as_ref());

        let mut guard = self.lock_conn()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| WebError::Store {
                op: "starting CSR enrollment transaction",
                source,
            })?;
        let claimed = tx
            .execute(
                "UPDATE cert_invites SET redeemed_cert_id = ?1
                 WHERE invite_id = ?2 AND redeemed_cert_id IS NULL",
                params![artifact.cert_id, trimmed_id],
            )
            .map_err(|source| WebError::Store {
                op: "claiming one-time cert_invite",
                source,
            })?;
        if claimed == 0 {
            return Err(WebError::Unauthorized {
                reason: "enrollment token has already been used",
            });
        }
        tx.execute(
            "INSERT INTO client_certs
                (cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                 not_after, revoked_at, last_seen_at, spki_der, cert_epoch, rotated_cert_pem,
                 rot_kind, os_posture, spv_level, attestation_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9, 1, NULL, ?10, ?11, ?12, ?13)",
            params![
                artifact.cert_id,
                artifact.name,
                artifact.spoke_name,
                artifact.fingerprint,
                artifact.cert_serial.as_slice(),
                i64::from(artifact.permissions.bits()),
                u64_to_i64(artifact.issued_at),
                u64_to_i64(artifact.not_after),
                spki_der.as_slice(),
                rot_kind,
                os_posture,
                spv_level,
                attestation_digest,
            ],
        )
        .map_err(|source| WebError::Store {
            op: "recording CSR-enrolled client certificate",
            source,
        })?;
        tx.commit().map_err(|source| WebError::Store {
            op: "committing CSR enrollment transaction",
            source,
        })?;
        let record = ClientCertRecord {
            cert_id: artifact.cert_id.clone(),
            name: artifact.name.clone(),
            spoke_name: artifact.spoke_name.clone(),
            fingerprint: artifact.fingerprint.clone(),
            cert_serial_hex: Some(encode_serial_hex(&artifact.cert_serial)),
            permissions: artifact.permissions,
            issued_at: artifact.issued_at,
            not_after: artifact.not_after,
            revoked_at: None,
            last_seen_at: None,
        };
        Ok((record, artifact))
    }

    /// Loads or creates the persistent `0600` `ECDSA P-521` ACME account key (`acme-account.key`).
    pub fn load_or_create_acme_account_key(&self) -> Result<AcmeAccountKey, WebError> {
        let key_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(ACME_ACCOUNT_KEY_FILENAME);
        if let Some(existing) = read_secret_key_file(&key_path)? {
            return AcmeAccountKey::from_pkcs8(existing.to_vec());
        }
        let generated = AcmeAccountKey::generate()?;
        write_secret_key_file_atomic(&key_path, generated.pkcs8_bytes())?;
        Ok(generated)
    }

    /// Loads the persisted ACME `WebPKI` certificate chain and `0600` private key (`acme-server.key`).
    pub fn load_acme_cert(&self) -> Result<Option<AcmeCertBundle>, WebError> {
        let row = {
            let guard = self.lock_conn()?;
            guard
                .query_row(
                    "SELECT chain_pem, domains_json, issued_at, not_after FROM acme_state WHERE id = 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|source| WebError::Store {
                    op: "loading acme_state",
                    source,
                })?
        };
        let Some((chain_pem, domains_json, issued_at, not_after)) = row else {
            return Ok(None);
        };
        let key_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(ACME_SERVER_KEY_FILENAME);
        let Some(key_pkcs8) = read_secret_key_file(&key_path)? else {
            return Ok(None);
        };
        let chain_der =
            decode_pem_cert_chain_or_der(chain_pem.as_bytes()).map_err(|_err| WebError::Crypto {
                what: "decoding persisted ACME PEM chain",
            })?;
        let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
        Ok(Some(AcmeCertBundle {
            chain_der,
            key_pkcs8,
            domains,
            issued_at: i64_to_u64(issued_at),
            not_after: i64_to_u64(not_after),
        }))
    }

    /// Persists an ACME certificate chain in `web.db` and its private key in `0600` `acme-server.key`.
    pub fn save_acme_cert(&self, bundle: &AcmeCertBundle) -> Result<(), WebError> {
        let key_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(ACME_SERVER_KEY_FILENAME);
        write_secret_key_file_atomic(&key_path, bundle.key_pkcs8.as_slice())?;
        let mut chain_pem = String::new();
        for der in &bundle.chain_der {
            chain_pem.push_str(&pki_encode_pem("CERTIFICATE", der));
        }
        let domains_json = serde_json::to_string(&bundle.domains).unwrap_or_else(|_| "[]".to_owned());
        let guard = self.lock_conn()?;
        guard
            .execute(
                "INSERT INTO acme_state (id, chain_pem, domains_json, issued_at, not_after)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                   chain_pem = excluded.chain_pem,
                   domains_json = excluded.domains_json,
                   issued_at = excluded.issued_at,
                   not_after = excluded.not_after",
                params![
                    chain_pem,
                    domains_json,
                    u64_to_i64(bundle.issued_at),
                    u64_to_i64(bundle.not_after),
                ],
            )
            .map_err(|source| WebError::Store {
                op: "saving acme_state",
                source,
            })?;
        Ok(())
    }

    /// Loads the persisted Security Posture Verification (SPV) [`PosturePolicy`] for `hopak-web`
    /// mTLS administration, defaulting to [`PosturePolicy::permissive`] when none has been saved.
    pub fn load_posture_policy(&self) -> Result<PosturePolicy, WebError> {
        let row: Option<String> = {
            let guard = self.lock_conn()?;
            guard
                .query_row("SELECT policy_json FROM spv_policy WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|source| WebError::Store {
                    op: "loading spv_policy",
                    source,
                })?
        };
        let Some(raw) = row else {
            return Ok(PosturePolicy::permissive());
        };
        let stored: StoredPosturePolicy =
            serde_json::from_str(&raw).map_err(|_err| WebError::InvalidInput {
                message: "persisted spv_policy JSON is malformed".to_owned(),
            })?;
        stored.into_policy()
    }

    /// Atomically persists the active Security Posture Verification (SPV) [`PosturePolicy`] into
    /// `web.db` so policy changes survive `hopak-web` restarts.
    pub fn save_posture_policy(&self, policy: &PosturePolicy) -> Result<(), WebError> {
        let stored = StoredPosturePolicy::from_policy(policy);
        let policy_json = serde_json::to_string(&stored).map_err(|_err| WebError::InvalidInput {
            message: "failed to serialize spv_policy".to_owned(),
        })?;
        let now = unix_now();
        let guard = self.lock_conn()?;
        guard
            .execute(
                "INSERT INTO spv_policy (id, policy_json, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                   policy_json = excluded.policy_json,
                   updated_at = excluded.updated_at",
                params![policy_json, u64_to_i64(now)],
            )
            .map_err(|source| WebError::Store {
                op: "saving spv_policy",
                source,
            })?;
        Ok(())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, WebError> {
        self.conn.lock().map_err(|_err| WebError::Crypto {
            what: "acquiring web store lock",
        })
    }
}

type RawCertTuple = (
    String,
    String,
    Option<String>,
    String,
    Option<Vec<u8>>,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
);

fn row_to_cert_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawCertTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

fn decode_cert_tuple(raw: RawCertTuple) -> Result<ClientCertRecord, WebError> {
    let (
        cert_id,
        name,
        spoke_name,
        fingerprint,
        cert_serial,
        bits,
        issued_at,
        not_after,
        revoked_at,
        last_seen_at,
    ) = raw;
    let permissions = PermissionSet::from_bits(u16::try_from(bits).unwrap_or(0))?;
    Ok(ClientCertRecord {
        cert_id,
        name,
        spoke_name,
        fingerprint,
        cert_serial_hex: cert_serial.as_deref().map(encode_serial_hex),
        permissions,
        issued_at: i64_to_u64(issued_at),
        not_after: i64_to_u64(not_after),
        revoked_at: revoked_at.map(i64_to_u64),
        last_seen_at: last_seen_at.map(i64_to_u64),
    })
}

fn resolve_unique_client_cert(
    conn: &Connection,
    key: &str,
    active_only: bool,
) -> Result<Option<ClientCertRecord>, WebError> {
    if key.is_empty() {
        return Ok(None);
    }
    let by_id = conn
        .query_row(
            "SELECT cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                    not_after, revoked_at, last_seen_at
             FROM client_certs WHERE cert_id = ?1",
            params![key],
            row_to_cert_tuple,
        )
        .optional()
        .map_err(|source| WebError::Store {
            op: "looking up client certificate by id",
            source,
        })?;
    if let Some(raw) = by_id {
        let rec = decode_cert_tuple(raw)?;
        if active_only && rec.revoked_at.is_some() {
            return Ok(None);
        }
        return Ok(Some(rec));
    }

    let mut stmt = conn
        .prepare(
            "SELECT cert_id, name, spoke_name, fingerprint, cert_serial, permissions, issued_at,
                    not_after, revoked_at, last_seen_at
             FROM client_certs WHERE name = ?1
             ORDER BY revoked_at IS NOT NULL ASC, issued_at DESC",
        )
        .map_err(|source| WebError::Store {
            op: "preparing client certificate name lookup",
            source,
        })?;
    let rows = stmt
        .query_map(params![key], row_to_cert_tuple)
        .map_err(|source| WebError::Store {
            op: "querying client certificates by name",
            source,
        })?;
    let mut active = Vec::new();
    let mut revoked = Vec::new();
    for row in rows {
        let rec = decode_cert_tuple(row.map_err(|source| WebError::Store {
            op: "decoding client certificate row",
            source,
        })?)?;
        if rec.revoked_at.is_none() {
            active.push(rec);
        } else {
            revoked.push(rec);
        }
    }
    if active.len() > 1 {
        return Err(WebError::Conflict {
            kind: "ambiguous certificate name (specify exact cert_id)",
            id: key.to_owned(),
        });
    }
    if let Some(one) = active.into_iter().next() {
        return Ok(Some(one));
    }
    if active_only {
        return Ok(None);
    }
    if revoked.len() > 1 {
        return Err(WebError::Conflict {
            kind: "ambiguous certificate name (specify exact cert_id)",
            id: key.to_owned(),
        });
    }
    Ok(revoked.into_iter().next())
}

fn is_serial_superseded(conn: &Connection, serial: &[u8]) -> Result<bool, WebError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM superseded_serials WHERE serial = ?1)",
        params![serial],
        |row| row.get::<_, bool>(0),
    )
    .map_err(|source| WebError::Store {
        op: "checking superseded certificate serials",
        source,
    })
}

fn rebuild_crl_on_conn(
    conn: &Connection,
    ca: &AdminCa,
    validity_secs: u64,
    now: u64,
) -> Result<SignedWebCrl, WebError> {
    let current_num = conn
        .query_row("SELECT crl_number FROM crl_state WHERE id = 1", [], |row| {
            row.get::<_, i64>(0)
        })
        .optional()
        .map_err(|source| WebError::Store {
            op: "reading current CRL number",
            source,
        })?
        .map(i64_to_u64)
        .unwrap_or(0);
    let mut stmt = conn
        .prepare(
            "SELECT cert_serial, revoked_at FROM client_certs
             WHERE revoked_at IS NOT NULL AND cert_serial IS NOT NULL
             ORDER BY revoked_at ASC, cert_id ASC",
        )
        .map_err(|source| WebError::Store {
            op: "preparing revoked serial query",
            source,
        })?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)))
        .map_err(|source| WebError::Store {
            op: "querying revoked serials",
            source,
        })?;
    let mut entries = Vec::new();
    for item in rows {
        let (serial, revoked_at) = item.map_err(|source| WebError::Store {
            op: "reading revoked serial row",
            source,
        })?;
        if !serial.is_empty() {
            entries.push(RevokedCertEntry {
                serial,
                revoked_at: i64_to_u64(revoked_at),
                reason: Some(1), // RFC 5280 keyCompromise / explicit revocation
            });
        }
    }
    drop(stmt);
    append_superseded_serials(conn, &mut entries)?;
    let next_num = current_num.saturating_add(1);
    let crl = ca.issue_crl(next_num, now, validity_secs, &entries)?;
    conn.execute(
        "INSERT INTO crl_state (id, crl_number, this_update, next_update, entries_count,
                                crl_der, crl_pem)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET
           crl_number = excluded.crl_number,
           this_update = excluded.this_update,
           next_update = excluded.next_update,
           entries_count = excluded.entries_count,
           crl_der = excluded.crl_der,
           crl_pem = excluded.crl_pem",
        params![
            u64_to_i64(crl.crl_number),
            u64_to_i64(crl.this_update),
            u64_to_i64(crl.next_update),
            i64::try_from(crl.entries_count).unwrap_or(i64::MAX),
            crl.crl_der.as_slice(),
            crl.crl_pem.as_str(),
        ],
    )
    .map_err(|source| WebError::Store {
        op: "persisting CRL state",
        source,
    })?;
    Ok(crl)
}

struct StoredPostureRow {
    epoch: i64,
    rot_kind: Option<String>,
    os_posture: Option<String>,
    spv_level: Option<String>,
    attestation_digest: Option<Vec<u8>>,
}

struct StoredRotationMeta {
    prev_serial: Vec<u8>,
    spki_der: Vec<u8>,
    prev_epoch: u64,
    rot_kind: Option<String>,
    os_posture: Option<String>,
    spv_level: Option<String>,
    attestation_digest: Option<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPosturePolicy {
    #[serde(default)]
    require_posture_claims: bool,
    #[serde(default)]
    require_hardware_rot: bool,
    #[serde(default)]
    require_hardware_attestation: bool,
    #[serde(default)]
    allowed_rots: Option<Vec<String>>,
    #[serde(default)]
    min_os_versions: BTreeMap<String, String>,
    #[serde(default)]
    required_roles: Vec<String>,
    #[serde(default)]
    allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    required_tags: Vec<String>,
    #[serde(default)]
    min_posture_epoch: Option<u64>,
}

impl StoredPosturePolicy {
    fn from_policy(policy: &PosturePolicy) -> Self {
        Self {
            require_posture_claims: policy.require_posture_claims,
            require_hardware_rot: policy.require_hardware_rot,
            require_hardware_attestation: policy.require_hardware_attestation,
            allowed_rots: policy
                .allowed_rots
                .as_ref()
                .map(|set| set.iter().map(|r| r.as_str().to_owned()).collect()),
            min_os_versions: policy
                .min_os_versions
                .iter()
                .map(|(fam, ver)| (fam.as_str().to_owned(), ver.to_string()))
                .collect(),
            required_roles: policy
                .required_roles
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect(),
            allowed_roles: policy
                .allowed_roles
                .as_ref()
                .map(|set| set.iter().map(|r| r.as_str().to_owned()).collect()),
            required_tags: policy.required_tags.iter().cloned().collect(),
            min_posture_epoch: policy.min_posture_epoch,
        }
    }

    fn into_policy(self) -> Result<PosturePolicy, WebError> {
        let allowed_rots = match self.allowed_rots {
            None => None,
            Some(list) => {
                let mut set = BTreeSet::new();
                for item in list {
                    let rot: HardwareRot = item.parse().map_err(|err| WebError::InvalidInput {
                        message: format!("persisted spv_policy has invalid rot `{item}`: {err}"),
                    })?;
                    set.insert(rot);
                }
                Some(set)
            }
        };
        let mut min_os_versions = BTreeMap::new();
        for (fam_s, ver_s) in self.min_os_versions {
            let fam: OsFamily = fam_s.parse().map_err(|err| WebError::InvalidInput {
                message: format!("persisted spv_policy has invalid os family `{fam_s}`: {err}"),
            })?;
            let ver: OsVersion = ver_s.parse().map_err(|err| WebError::InvalidInput {
                message: format!("persisted spv_policy has invalid os version `{ver_s}`: {err}"),
            })?;
            min_os_versions.insert(fam, ver);
        }
        let mut required_roles = BTreeSet::new();
        for item in self.required_roles {
            let role: CertRole = item.parse().map_err(|err| WebError::InvalidInput {
                message: format!("persisted spv_policy has invalid role `{item}`: {err}"),
            })?;
            required_roles.insert(role);
        }
        let allowed_roles = match self.allowed_roles {
            None => None,
            Some(list) => {
                let mut set = BTreeSet::new();
                for item in list {
                    let role: CertRole = item.parse().map_err(|err| WebError::InvalidInput {
                        message: format!("persisted spv_policy has invalid allowed role `{item}`: {err}"),
                    })?;
                    set.insert(role);
                }
                Some(set)
            }
        };
        let required_tags: BTreeSet<String> = self.required_tags.into_iter().collect();
        Ok(PosturePolicy {
            require_posture_claims: self.require_posture_claims,
            require_hardware_rot: self.require_hardware_rot,
            allowed_rots,
            require_hardware_attestation: self.require_hardware_attestation,
            min_os_versions,
            required_roles,
            allowed_roles,
            required_tags,
            min_posture_epoch: self.min_posture_epoch,
        })
    }
}

type StoredPostureColumns = (Option<String>, Option<String>, Option<String>, Option<Vec<u8>>);

fn encode_stored_posture(posture: Option<&SecurityPosture>) -> StoredPostureColumns {
    let Some(p) = posture else {
        return (None, None, None, None);
    };
    (
        Some(p.rot.as_str().to_owned()),
        Some(p.os.to_claim_value()),
        Some(p.attestation.as_str().to_owned()),
        p.attestation_digest.map(|d| d.to_vec()),
    )
}

fn decode_stored_posture(
    rot_kind: Option<&str>,
    os_posture: Option<&str>,
    spv_level: Option<&str>,
    attestation_digest: Option<&[u8]>,
    epoch: u64,
) -> Result<Option<SecurityPosture>, WebError> {
    match (rot_kind, os_posture, spv_level) {
        (None, None, None) => Ok(None),
        (Some(rot_s), Some(os_s), Some(spv_s)) => {
            let rot: HardwareRot = rot_s.parse().map_err(|_err| WebError::InvalidInput {
                message: "stored client certificate has invalid rot_kind".to_owned(),
            })?;
            let os: OsPosture = os_s.parse().map_err(|_err| WebError::InvalidInput {
                message: "stored client certificate has invalid os_posture".to_owned(),
            })?;
            let level: AttestationLevel = spv_s.parse().map_err(|_err| WebError::InvalidInput {
                message: "stored client certificate has invalid spv_level".to_owned(),
            })?;
            let mut posture = SecurityPosture::new(os, rot, level, epoch);
            if let Some(digest_bytes) = attestation_digest
                && !digest_bytes.is_empty()
            {
                let digest: [u8; 32] = digest_bytes.try_into().map_err(|_err| WebError::InvalidInput {
                    message: "stored client certificate has invalid attestation_digest length".to_owned(),
                })?;
                posture = posture.with_attestation_digest(digest);
            }
            Ok(Some(posture))
        }
        _ => Err(WebError::InvalidInput {
            message: "stored client certificate has incomplete SPV posture columns".to_owned(),
        }),
    }
}

fn append_superseded_serials(conn: &Connection, entries: &mut Vec<RevokedCertEntry>) -> Result<(), WebError> {
    let mut sup_stmt = conn
        .prepare(
            "SELECT serial, revoked_at, reason FROM superseded_serials
             ORDER BY revoked_at ASC, serial ASC",
        )
        .map_err(|source| WebError::Store {
            op: "preparing superseded serial query",
            source,
        })?;
    let sup_rows = sup_stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|source| WebError::Store {
            op: "querying superseded serials",
            source,
        })?;
    for item in sup_rows {
        let (serial, revoked_at, reason) = item.map_err(|source| WebError::Store {
            op: "reading superseded serial row",
            source,
        })?;
        if !serial.is_empty() && !entries.iter().any(|e| e.serial == serial) {
            entries.push(RevokedCertEntry {
                serial,
                revoked_at: i64_to_u64(revoked_at),
                reason: u8::try_from(reason).ok(),
            });
        }
    }
    Ok(())
}

fn ensure_client_cert_columns(conn: &Connection) -> Result<(), WebError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(client_certs)")
        .map_err(|source| WebError::Store {
            op: "inspecting client_certs schema",
            source,
        })?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|source| WebError::Store {
            op: "reading client_certs columns",
            source,
        })?;
    let mut existing = std::collections::BTreeSet::new();
    for col in cols {
        existing.insert(col.map_err(|source| WebError::Store {
            op: "decoding client_certs column name",
            source,
        })?);
    }
    let additions = [
        (
            "cert_serial",
            "ALTER TABLE client_certs ADD COLUMN cert_serial BLOB",
        ),
        (
            "spki_der",
            "ALTER TABLE client_certs ADD COLUMN spki_der BLOB NOT NULL DEFAULT X''",
        ),
        (
            "cert_epoch",
            "ALTER TABLE client_certs ADD COLUMN cert_epoch INTEGER NOT NULL DEFAULT 1",
        ),
        (
            "rotated_cert_pem",
            "ALTER TABLE client_certs ADD COLUMN rotated_cert_pem TEXT",
        ),
        ("rot_kind", "ALTER TABLE client_certs ADD COLUMN rot_kind TEXT"),
        (
            "os_posture",
            "ALTER TABLE client_certs ADD COLUMN os_posture TEXT",
        ),
        ("spv_level", "ALTER TABLE client_certs ADD COLUMN spv_level TEXT"),
        (
            "attestation_digest",
            "ALTER TABLE client_certs ADD COLUMN attestation_digest BLOB",
        ),
    ];
    for (col_name, sql) in additions {
        if !existing.contains(col_name) {
            conn.execute(sql, []).map_err(|source| WebError::Store {
                op: "migrating client_certs schema column",
                source,
            })?;
        }
    }
    Ok(())
}

fn normalize_sans(sans: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in sans {
        let t = s.trim();
        if !t.is_empty() && !out.iter().any(|x: &String| x == t) {
            out.push(t.to_owned());
        }
    }
    for def in ["localhost", "127.0.0.1", "::1"] {
        if !out.iter().any(|x| x == def) {
            out.push(def.to_owned());
        }
    }
    out
}

fn validate_username(username: &str) -> Result<&str, WebError> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(WebError::InvalidInput {
            message: "username must be 1 to 32 characters".to_owned(),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WebError::InvalidInput {
            message: "username may contain only letters, digits, '.', '-', and '_'".to_owned(),
        });
    }
    Ok(trimmed)
}

fn validate_password(password: &str) -> Result<(), WebError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(WebError::InvalidInput {
            message: format!("password must be at least {MIN_PASSWORD_LEN} characters"),
        });
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(WebError::InvalidInput {
            message: format!("password must be at most {MAX_PASSWORD_LEN} characters"),
        });
    }
    Ok(())
}

/// Argon2id parameters: RFC 9106 second option in production (64 MiB, 3 iterations, 1 lane).
/// In unit tests we use lighter parameters so tests execute quickly while exercising the full path.
const fn argon2_cost() -> (u32, u32) {
    #[cfg(test)]
    {
        (4_096, 1)
    }
    #[cfg(not(test))]
    {
        (65_536, 3)
    }
}

fn hash_password(password: &str) -> Result<Zeroizing<String>, WebError> {
    let mut salt_bytes = [0_u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|_err| WebError::Crypto {
        what: "generating Argon2id salt",
    })?;
    let (mem_kib, time_cost) = argon2_cost();
    let params = Params::new(mem_kib, time_cost, 1, Some(32)).map_err(|_err| WebError::Crypto {
        what: "configuring Argon2id parameters",
    })?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut digest = Zeroizing::new([0_u8; 32]);
    hasher
        .hash_password_into(password.as_bytes(), &salt_bytes, digest.as_mut_slice())
        .map_err(|_err| WebError::Crypto {
            what: "hashing web user password",
        })?;
    let salt_b64 = B64_NO_PAD.encode(salt_bytes);
    let hash_b64 = B64_NO_PAD.encode(digest.as_slice());
    Ok(Zeroizing::new(format!(
        "$argon2id$v=19$m={mem_kib},t={time_cost},p=1${salt_b64}${hash_b64}"
    )))
}

fn verify_password(password: &str, phc: &str) -> bool {
    let parts: Vec<&str> = phc.split('$').collect();
    let [_, "argon2id", "v=19", param_str, salt_b64, hash_b64] = parts.as_slice() else {
        return false;
    };
    let mut mem_kib = None;
    let mut time_cost = None;
    let mut lanes = None;
    for kv in param_str.split(',') {
        if let Some(v) = kv.strip_prefix("m=") {
            mem_kib = v.parse::<u32>().ok();
        } else if let Some(v) = kv.strip_prefix("t=") {
            time_cost = v.parse::<u32>().ok();
        } else if let Some(v) = kv.strip_prefix("p=") {
            lanes = v.parse::<u32>().ok();
        }
    }
    let (Some(m), Some(t), Some(p)) = (mem_kib, time_cost, lanes) else {
        return false;
    };
    let Ok(salt_bytes) = B64_NO_PAD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = B64_NO_PAD.decode(hash_b64) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let Ok(params) = Params::new(m, t, p, Some(32)) else {
        return false;
    };
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut actual = Zeroizing::new([0_u8; 32]);
    if hasher
        .hash_password_into(password.as_bytes(), &salt_bytes, actual.as_mut_slice())
        .is_err()
    {
        return false;
    }
    // Constant-time equality over the 32-byte digest.
    let mut diff = 0_u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Precomputed valid Argon2id PHC hash used to equalize latency on unknown usernames.
fn dummy_password_phc() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let (mem_kib, time_cost) = argon2_cost();
        // 16 zero salt bytes (22 base64url/std chars) + 32 zero hash bytes (43 chars).
        format!(
            "$argon2id$v=19$m={mem_kib},t={time_cost},p=1$\
             AAAAAAAAAAAAAAAAAAAAAA$\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
    })
}

/// Atomically writes a secret key file with `O_CREAT | O_EXCL | O_NOFOLLOW`, CSPRNG temp suffix,
/// explicit `fchmod(0o600)`, `sync_all()`, and `rename`.
fn write_secret_key_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), WebError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(|_err| WebError::Crypto {
        what: "generating temp file nonce",
    })?;
    let mut hex_nonce = String::with_capacity(16);
    for b in nonce {
        use std::fmt::Write as _;
        let _infallible = write!(hex_nonce, "{b:02x}");
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(WebError::InvalidInput {
            message: format!("refusing to write secret key over symlink {}", path.display()),
        });
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("key");
    let tmp_path = parent.join(format!(".{name}.tmp.{hex_nonce}"));
    // POSIX O_CREAT | O_EXCL (`create_new(true)`) guarantees symlinks are never followed.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|source| WebError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(source) = write_res {
        let _ignore = fs::remove_file(&tmp_path);
        return Err(WebError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ignore = fs::remove_file(&tmp_path);
        return Err(WebError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Reads a bounded secret key file into a [`Zeroizing`] buffer, rejecting symlinks, TOCTOU
/// swaps, oversized files, and non-regular files. Returns `Ok(None)` if the file does not exist.
fn read_secret_key_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, WebError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(WebError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(WebError::InvalidInput {
            message: format!("{} is not a regular file", path.display()),
        });
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(WebError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let meta = file.metadata().map_err(|source| WebError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() || meta.dev() != lmeta.dev() || meta.ino() != lmeta.ino() {
        return Err(WebError::InvalidInput {
            message: format!("{} changed or is not a regular file", path.display()),
        });
    }
    if !meta.is_file() || meta.len() > MAX_CA_KEY_BYTES {
        return Err(WebError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "AdminCa key file must be a regular file <= 4 KiB",
            ),
        });
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(256)));
    let mut handle: File = file;
    handle.read_to_end(&mut buf).map_err(|source| WebError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(Some(buf))
}

fn unseal_admin_ca_key_if_needed(
    ca_key_path: &Path,
    raw: Zeroizing<Vec<u8>>,
    explicit_pass: Option<&Passphrase>,
) -> Result<Zeroizing<Vec<u8>>, WebError> {
    if !raw.starts_with(b"hpkseal\x02") && !raw.starts_with(b"hpkseal\x01") {
        return Ok(raw);
    }
    let env_pass = if explicit_pass.is_none() {
        let pass_file =
            std::env::var_os("HOPAK_WEB_CA_PASSPHRASE_FILE").ok_or_else(|| WebError::InvalidInput {
                message: format!(
                    "AdminCa key {} is hpkseal-sealed; set HOPAK_WEB_CA_PASSPHRASE_FILE or pass a passphrase",
                    ca_key_path.display()
                ),
            })?;
        let pass_path = PathBuf::from(pass_file);
        let mut bytes = Zeroizing::new(fs::read(&pass_path).map_err(|source| WebError::Io {
            path: pass_path,
            source,
        })?);
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        Some(Passphrase::from_bytes(bytes.to_vec()))
    } else {
        None
    };
    let Some(pass) = explicit_pass.or(env_pass.as_ref()) else {
        return Err(WebError::InvalidInput {
            message: "missing AdminCa passphrase".to_owned(),
        });
    };
    let opened = hpkseal::open_any(
        pass,
        SealV2Context::software(SealPurpose::WebAdminCa, None),
        raw.as_slice(),
    )
    .map_err(|_err| WebError::Unauthorized {
        reason: "invalid AdminCa passphrase or seal purpose mismatch",
    })?;
    Ok(Zeroizing::new(opened.expose_bytes().to_vec()))
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn user_crud_and_argon2_login_verification() {
        let dir = tempdir().unwrap();
        let store = WebStore::open_dir(dir.path()).unwrap();

        let created = store
            .create_user("admin", "router-pass-1234", PermissionSet::FULL)
            .unwrap();
        assert_eq!(created.username, "admin");
        let _err = store
            .create_user("admin", "another-pass", PermissionSet::VIEWER)
            .unwrap_err();

        let authed = store.verify_user_login("admin", "router-pass-1234").unwrap();
        assert_eq!(authed.permissions, PermissionSet::FULL);
        let _err = store.verify_user_login("admin", "wrong-password").unwrap_err();

        store
            .update_user("admin", Some(PermissionSet::OPERATOR), Some(true))
            .unwrap();
        let _err = store.verify_user_login("admin", "router-pass-1234").unwrap_err();

        store.update_user("admin", None, Some(false)).unwrap();
        store.set_user_password("admin", "new-router-pass-5678").unwrap();
        let _err = store.verify_user_login("admin", "router-pass-1234").unwrap_err();
        let authed2 = store.verify_user_login("admin", "new-router-pass-5678").unwrap();
        assert_eq!(authed2.permissions, PermissionSet::OPERATOR);
    }

    #[test]
    fn client_cert_lifecycle_and_immediate_revocation() {
        let dir = tempdir().unwrap();
        let store = WebStore::open_dir(dir.path()).unwrap();
        let (ca, _srv) = store.ensure_pki(&["100.80.7.1".to_owned()]).unwrap();
        let now = unix_now();
        let issued = ca
            .issue_client_cert(
                "my-iphone",
                Some("phone-stock"),
                PermissionSet::parse_spec("read,devices").unwrap(),
                "https://100.80.7.1:8443",
                30,
                now,
            )
            .unwrap();
        store.record_client_cert(&issued).unwrap();

        let authed = store
            .authenticate_client_cert(&issued.fingerprint, now + 10)
            .unwrap();
        assert_eq!(authed.name, "my-iphone");
        assert_eq!(authed.permissions.to_csv(), "read,devices");
        assert_eq!(authed.last_seen_at, Some(now + 10));

        // Update permissions live.
        let updated = store
            .update_client_cert_permissions(&issued.cert_id, PermissionSet::VIEWER)
            .unwrap();
        assert_eq!(updated.permissions, PermissionSet::VIEWER);

        // Revoke immediately blocks authentication.
        store.revoke_client_cert(&issued.cert_id).unwrap();
        let _err = store
            .authenticate_client_cert(&issued.fingerprint, now + 20)
            .unwrap_err();
    }

    #[test]
    fn duplicate_client_cert_names_reject_ambiguous_lookup_and_isolate_cert_id_updates() {
        let dir = tempdir().expect("tempdir");
        let store = WebStore::open_dir(dir.path()).expect("open web store");
        let (ca, _srv) = store.ensure_pki(&["192.0.2.1".to_owned()]).expect("ensure pki");
        let now = unix_now();

        let first = ca
            .issue_client_cert(
                "shared-ipad",
                Some("ipad-a"),
                PermissionSet::FULL,
                "https://192.0.2.1:8443",
                30,
                now,
            )
            .expect("issue first cert");
        let second = ca
            .issue_client_cert(
                "shared-ipad",
                Some("ipad-b"),
                PermissionSet::VIEWER,
                "https://192.0.2.1:8443",
                30,
                now + 1,
            )
            .expect("issue second cert");
        store.record_client_cert(&first).expect("record first");
        store.record_client_cert(&second).expect("record second");

        // Ambiguous name lookups, permission updates, and revocations must reject with Conflict
        // rather than silently mutating both rows or picking an arbitrary certificate.
        assert!(matches!(
            store.get_client_cert("shared-ipad"),
            Err(WebError::Conflict { .. })
        ));
        assert!(matches!(
            store.update_client_cert_permissions("shared-ipad", PermissionSet::OPERATOR),
            Err(WebError::Conflict { .. })
        ));
        assert!(matches!(
            store.revoke_client_cert("shared-ipad"),
            Err(WebError::Conflict { .. })
        ));

        // Updating by exact `cert_id` mutates only that single certificate.
        let updated_first = store
            .update_client_cert_permissions(&first.cert_id, PermissionSet::OPERATOR)
            .expect("update first by cert_id");
        assert_eq!(updated_first.permissions, PermissionSet::OPERATOR);
        let untouched_second = store
            .get_client_cert(&second.cert_id)
            .expect("lookup second by cert_id")
            .expect("second exists");
        assert_eq!(untouched_second.permissions, PermissionSet::VIEWER);

        // Once the first certificate is revoked by `cert_id`, only one active `"shared-ipad"`
        // remains, so name lookup resolves unambiguously to `second.cert_id`.
        store
            .revoke_client_cert(&first.cert_id)
            .expect("revoke first by cert_id");
        let resolved = store
            .get_client_cert("shared-ipad")
            .expect("unambiguous active lookup")
            .expect("active cert present");
        assert_eq!(resolved.cert_id, second.cert_id);
    }

    #[test]
    fn user_mutations_monotonically_advance_updated_at_within_same_second() {
        let dir = tempdir().expect("tempdir");
        let store = WebStore::open_dir(dir.path()).expect("open web store");
        let created = store
            .create_user("alice", "initial-pass-1234", PermissionSet::FULL)
            .expect("create user");
        let t0 = created.updated_at;

        let after_perms = store
            .update_user("alice", Some(PermissionSet::OPERATOR), None)
            .expect("update permissions");
        assert!(
            after_perms.updated_at > t0,
            "expected {} > {t0}",
            after_perms.updated_at
        );

        store
            .set_user_password("alice", "rotated-pass-5678")
            .expect("rotate password");
        let after_pw = store.get_user("alice").expect("get alice").expect("alice exists");
        assert!(
            after_pw.updated_at > after_perms.updated_at,
            "expected {} > {}",
            after_pw.updated_at,
            after_perms.updated_at
        );

        let after_disable = store
            .update_user("alice", None, Some(true))
            .expect("disable alice");
        assert!(
            after_disable.updated_at > after_pw.updated_at,
            "expected {} > {}",
            after_disable.updated_at,
            after_pw.updated_at
        );
    }

    #[test]
    fn spv_posture_persisted_and_preserved_across_permission_rotation() {
        let dir = tempdir().expect("tempdir");
        let store = WebStore::open_dir(dir.path()).expect("open web store");
        let now = unix_now();
        let (ca, _srv) = store.ensure_pki_at(&["192.0.2.1".to_owned()], now).expect("pki");

        let invite = store
            .create_cert_invite(
                &ca,
                "enclave-iphone",
                Some("iphone-spv"),
                PermissionSet::OPERATOR,
                90,
                900,
                "https://192.0.2.1:8443",
                now,
            )
            .expect("create invite");
        let parsed = crate::pki::parse_enroll_token(&invite.enroll_token).expect("parse invite");
        let client_key =
            hopak_pki::PkiKeyPair::generate(hopak_pki::PkiSigAlg::EcdsaP521Sha512).expect("client key");
        let csr = hopak_pki::build_csr(&client_key, "enclave-iphone", &[]).expect("csr");
        let initial_posture = SecurityPosture::new(
            OsPosture::new(hopak_pki::OsFamily::Ios, hopak_pki::OsVersion::new(18, 3, 1)),
            HardwareRot::SecureEnclave,
            AttestationLevel::HardwareAttested,
            1,
        )
        .with_attestation_digest([0xAB_u8; 32]);

        let (rec, _artifact) = store
            .redeem_cert_invite_with_csr_and_posture(
                &ca,
                &parsed.invite_id,
                &parsed.secret,
                csr.csr_pem.as_bytes(),
                Some(&initial_posture),
                now,
            )
            .expect("redeem CSR with SPV posture");

        let loaded_posture = store
            .get_client_cert_posture(&rec.cert_id)
            .expect("load posture")
            .expect("posture stored");
        assert_eq!(loaded_posture, initial_posture);

        // Rotate permissions -> reissued cert MUST preserve SPV posture & bump epoch to 2!
        let rotated = store
            .rotate_client_cert_on_permission_change(&ca, &rec.cert_id, PermissionSet::VIEWER, now + 60)
            .expect("rotate permissions");
        assert_eq!(rotated.new_epoch, 2);
        let reissued_pem = rotated.reissued_cert_pem.expect("reissued cert pem");
        let reissued_der =
            hopak_pki::decode_pem_or_der(reissued_pem.as_bytes(), "CERTIFICATE").expect("decode pem");
        let claims = extract_leaf_claims(&reissued_der).expect("extract reissued claims");
        let rotated_posture = claims.posture.expect("SPV posture preserved on rotated cert");
        assert_eq!(rotated_posture.rot, HardwareRot::SecureEnclave);
        assert_eq!(
            rotated_posture.os,
            OsPosture::new(hopak_pki::OsFamily::Ios, hopak_pki::OsVersion::new(18, 3, 1))
        );
        assert_eq!(rotated_posture.attestation, AttestationLevel::HardwareAttested);
        assert_eq!(rotated_posture.attestation_digest, Some([0xAB_u8; 32]));
        assert_eq!(rotated_posture.posture_epoch, 2);
    }

    #[test]
    fn empty_spki_rejects_inplace_rotation_and_superseded_serial_blocks_auth_immediately() {
        let dir = tempdir().expect("tempdir");
        let store = WebStore::open_dir(dir.path()).expect("open web store");
        let now = unix_now();
        let (ca, _srv) = store.ensure_pki_at(&["192.0.2.1".to_owned()], now).expect("pki");

        let issued = ca
            .issue_client_cert(
                "legacy-phone",
                None,
                PermissionSet::OPERATOR,
                "https://192.0.2.1:8443",
                90,
                now,
            )
            .expect("issue client cert");
        let rec = store.record_client_cert(&issued).expect("record cert");

        // Simulate a pre-migration legacy row with empty spki_der.
        {
            let guard = store.lock_conn().expect("lock");
            guard
                .execute(
                    "UPDATE client_certs SET spki_der = X'' WHERE cert_id = ?1",
                    params![rec.cert_id],
                )
                .expect("clear spki");
        }
        let err = store
            .rotate_client_cert_on_permission_change(&ca, &rec.cert_id, PermissionSet::VIEWER, now + 10)
            .unwrap_err();
        assert!(
            matches!(err, WebError::InvalidInput { .. }),
            "empty SPKI must reject in-place rotation cleanly: {err:?}"
        );
        assert_eq!(
            store.revoked_serial_count().expect("count"),
            0,
            "failed rotation must not pollute superseded_serials"
        );

        // Now test a normal cert with SPKI: rotation atomically updates superseded_serials,
        // client_certs, and crl_state, and immediately blocks superseded serial auth.
        let active = ca
            .issue_client_cert(
                "active-phone",
                None,
                PermissionSet::OPERATOR,
                "https://192.0.2.1:8443",
                90,
                now,
            )
            .expect("issue active cert");
        let active_rec = store.record_client_cert(&active).expect("record active");
        let rotated = store
            .rotate_client_cert_on_permission_change(
                &ca,
                &active_rec.cert_id,
                PermissionSet::VIEWER,
                now + 30,
            )
            .expect("atomic rotation");
        assert_eq!(rotated.crl.entries_count, 1);

        // Old serial is rejected by authenticate_client_cert_with_serial immediately.
        let sup_err = store
            .authenticate_client_cert_with_serial(&active.fingerprint, &active.cert_serial, now + 31)
            .unwrap_err();
        assert!(matches!(sup_err, WebError::Unauthorized { .. }), "{sup_err:?}");

        // Even if an active row's own serial appears in superseded_serials (e.g. keep-alive race),
        // authenticate_client_cert MUST reject it immediately.
        let new_serial = {
            let pem = rotated.reissued_cert_pem.as_deref().expect("reissued pem");
            let der = hopak_pki::decode_pem_or_der(pem.as_bytes(), "CERTIFICATE").expect("der");
            crate::pki::extract_cert_serial(&der).expect("serial")
        };
        store
            .authenticate_client_cert_with_serial(&rotated.record.fingerprint, &new_serial, now + 32)
            .expect("rotated cert authenticates");
        {
            let guard = store.lock_conn().expect("lock");
            guard
                .execute(
                    "INSERT INTO superseded_serials (serial, cert_id, revoked_at, reason)
                     VALUES (?1, ?2, ?3, 4)",
                    params![new_serial.as_slice(), active_rec.cert_id, u64_to_i64(now + 33)],
                )
                .expect("insert superseded serial");
        }
        let blocked = store
            .authenticate_client_cert(&rotated.record.fingerprint, now + 34)
            .unwrap_err();
        assert!(matches!(blocked, WebError::Unauthorized { .. }), "{blocked:?}");
    }

    #[test]
    fn posture_policy_defaults_to_permissive_and_roundtrips_across_reopen() {
        let dir = tempdir().expect("tempdir");
        {
            let store = WebStore::open_dir(dir.path()).expect("open store");
            assert_eq!(
                store.load_posture_policy().expect("default policy"),
                PosturePolicy::permissive()
            );

            let mut policy = PosturePolicy::strict_hardware_attested()
                .with_allowed_rots([HardwareRot::Tpm2, HardwareRot::SecureEnclave])
                .with_min_os_version(OsFamily::Ios, OsVersion::new(18, 2, 0))
                .with_min_os_version(OsFamily::Linux, OsVersion::new(6, 6, 0))
                .with_required_role(CertRole::Admin)
                .with_required_tag("ops");
            policy.allowed_roles = Some(BTreeSet::from([CertRole::Admin, CertRole::Hub]));
            policy.min_posture_epoch = Some(3);
            store.save_posture_policy(&policy).expect("save policy");
        }

        // Reopen a brand-new WebStore handle on the same directory to verify SQLite durability.
        let reopened = WebStore::open_dir(dir.path()).expect("reopen store");
        let loaded = reopened.load_posture_policy().expect("load persisted policy");
        assert!(loaded.require_posture_claims);
        assert!(loaded.require_hardware_rot);
        assert!(loaded.require_hardware_attestation);
        assert_eq!(
            loaded.allowed_rots,
            Some(BTreeSet::from([HardwareRot::Tpm2, HardwareRot::SecureEnclave]))
        );
        assert_eq!(
            loaded.min_os_versions.get(&OsFamily::Ios),
            Some(&OsVersion::new(18, 2, 0))
        );
        assert_eq!(
            loaded.min_os_versions.get(&OsFamily::Linux),
            Some(&OsVersion::new(6, 6, 0))
        );
        assert!(loaded.required_roles.contains(&CertRole::Admin));
        assert_eq!(
            loaded.allowed_roles,
            Some(BTreeSet::from([CertRole::Admin, CertRole::Hub]))
        );
        assert!(loaded.required_tags.contains("ops"));
        assert_eq!(loaded.min_posture_epoch, Some(3));
    }
}
