//! Coordinator database backup and verified restore (DESIGN.md sections 4.5 and 15.2).
//!
//! # Backup (`VACUUM INTO`)
//!
//! [`backup_file`] and [`crate::Store::backup`] create a consistent, self-contained SQLite snapshot using
//! `VACUUM INTO` inside a private `0700` staging directory beside the output path, set mode `0600` on the
//! staged snapshot, `fsync` the file, atomically rename it onto the output path, and `fsync` the parent
//! directory. A plain file copy of a WAL database can miss committed transactions; `VACUUM INTO` captures
//! a consistent transaction snapshot even while the coordinator daemon is running.
//!
//! # Verified restore (`--from-cache` and `--from-backup`)
//!
//! Nothing in a cache file or backup database is trusted because it sits on disk:
//!
//! - [`restore_from_cache`] checks the `hpkcache` header (magic, version, length, SHA-256), decodes the
//!   `hopak.v1.Update`, and verifies every signed object through [`TrustState::restore`] against a trusted
//!   `(MeshId, Anchor)`. If any object in the cache fails verification or no roster verifies, the restore is
//!   rejected and the target database is left untouched.
//! - [`restore_from_backup`] opens the backup database read-only, reads raw envelopes from `roster`,
//!   `record`, `freshness`, and `redemption`, verifies every object through [`TrustState::restore`] (and
//!   invite credentials for redemptions), drops any unverified rows, and rebuilds a clean coordinator
//!   database containing only verified objects (preserving verified roster history).

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use hopak_proto::{CrlNumber, MeshId, RosterHash, Serial, SignedKind, WallTime, wire};
use hopak_trust::{Anchor, Batch, BatchReport, Confirmation, TrustState, check_signature_key, roster_hash};
use prost::Message as _;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

use crate::error::{BackupError, RestoreError, StoreError, chain};
use crate::sha256;
use crate::store::{
    self, BUSY_TIMEOUT, HeldRedemption, Listed, Rejected, SCHEMA_VERSION, history_of, mesh_row,
    reverify_redemption, write_restored_db,
};

/// File permissions applied to every backup and restored coordinator database: owner read/write only.
pub const BACKUP_MODE: u32 = 0o600;

/// Directory permissions for private staging directories created during atomic backup and restore.
const STAGING_DIR_MODE: u32 = 0o700;

/// The 8-byte magic header of an agent cache file (DESIGN.md section 4.4).
pub const CACHE_MAGIC: &[u8; 8] = b"hpkcache";

/// The cache format version this coordinator reads and writes.
pub const CACHE_VERSION: u8 = 1;

/// Fixed byte length of the cache header: magic (8) + version (1) + reserved (3) + len (4) + sha256 (32).
pub const CACHE_HEADER_LEN: usize = 48;

/// Maximum cache file size accepted (16 MiB, matching `hopakd::cache::MAX_CACHE_LEN`).
pub const MAX_CACHE_LEN: usize = 16 * 1024 * 1024;

/// Maximum SQLite backup file size accepted before opening SQLite (256 MiB, CORE-04).
/// Prevents an untrusted multi-gigabyte file from exhausting memory or I/O during verify/restore.
pub const MAX_BACKUP_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum BLOB length permitted in any signed-object backup column (256 KiB, matching `MAX_FRAME_LEN`).
const MAX_BACKUP_BLOB_BYTES: i64 = 256 * 1024;

/// Maximum `key_id` BLOB length permitted in backup rows (8-byte `KeyId`, padded generously to 64 bytes).
const MAX_BACKUP_KEY_ID_BYTES: i64 = 64;

/// Maximum signature BLOB length permitted in backup rows (64-byte Ed25519, capped at 512 bytes).
const MAX_BACKUP_SIG_BYTES: i64 = 512;

/// Maximum roster rows read from a single backup database before refusing as hostile/oversized.
const MAX_BACKUP_ROSTER_ROWS: i64 = 16_384;

/// Maximum node record rows read from a single backup database (mesh holds at most 65,534 nodes).
const MAX_BACKUP_RECORD_ROWS: i64 = 65_536;

/// Maximum witness freshness statement rows read from a single backup database.
const MAX_BACKUP_FRESHNESS_ROWS: i64 = 4_096;

/// Maximum CRL rows read from a single backup database.
const MAX_BACKUP_CRL_ROWS: i64 = 64;

/// Maximum pending redemption rows read from a single backup database.
const MAX_BACKUP_REDEMPTION_ROWS: i64 = 16_384;

/// Maximum `sqlite_schema` entries permitted in a single backup database.
const MAX_BACKUP_SCHEMA_ROWS: i64 = 256;

/// Safety overrides controlling anchor replacement and serial/CRL rollback checks when restoring
/// over an existing coordinator database (CORE-04).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Permit overwriting an existing target database belonging to a different mesh or anchor.
    pub force_new_anchor: bool,
    /// Permit restoring a backup with a lower roster serial or CRL number than the existing target.
    pub allow_rollback: bool,
}

/// Summary returned by [`verify_backup`] after cryptographically verifying a backup file read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupVerification {
    /// Verified mesh identifier.
    pub mesh: MeshId,
    /// Verified anchor.
    pub anchor: Anchor,
    /// Verified roster serial in force, if any.
    pub serial: Option<Serial>,
    /// Verified CRL number in force, if any.
    pub crl_number: Option<CrlNumber>,
    /// Count of verified rosters.
    pub rosters: usize,
    /// Count of verified node records.
    pub records: usize,
    /// Count of verified freshness statements.
    pub freshness: usize,
    /// Count of verified pending redemptions.
    pub redemptions: usize,
    /// Count of unverified rows omitted during verification.
    pub rejected: Rejected,
}

/// Summary returned by a successful backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    /// Path where the atomic backup was written.
    pub output: PathBuf,
    /// Size of the written backup file in bytes.
    pub bytes: u64,
    /// Mesh recorded in the backed-up database, if initialized.
    pub mesh: Option<MeshId>,
    /// Roster serial in force in the backed-up database, if any.
    pub serial: Option<Serial>,
}

/// Summary returned by a successful restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Path of the rebuilt coordinator database.
    pub target: PathBuf,
    /// Restored mesh identifier.
    pub mesh: MeshId,
    /// Serial of the restored roster in force, if any.
    pub serial: Option<Serial>,
    /// Issue timestamp (`issued_at`) of the restored roster in force, if any.
    pub issued_at: Option<WallTime>,
    /// Number of verified rosters written to the rebuilt database.
    pub rosters: usize,
    /// Number of verified node records written to the rebuilt database.
    pub records: usize,
    /// Number of verified freshness statements written to the rebuilt database.
    pub freshness: usize,
    /// Number of verified redemptions written to the rebuilt database.
    pub redemptions: usize,
    /// Unverified rows rejected and omitted while restoring from a backup.
    pub rejected: Rejected,
}

/// Backs up the coordinator database at `source` to `output` using SQLite `VACUUM INTO`, atomically and
/// with mode `0600` (DESIGN.md sections 4.5 and 15.2).
pub fn backup_file(source: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<BackupReport, BackupError> {
    let source = source.as_ref();
    let output = output.as_ref();
    if !source.exists() {
        return Err(BackupError::MissingSource {
            path: source.to_owned(),
        });
    }
    let conn = Connection::open(source).map_err(|err| StoreError::Open {
        path: source.to_owned(),
        source: err,
    })?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(|err| StoreError::Open {
        path: source.to_owned(),
        source: err,
    })?;
    vacuum_into(&conn, source, output)
}

/// Runs `VACUUM INTO` from an open connection into a mode-`0700` staging directory beside `output`, sets
/// mode `0600`, syncs the file, atomically renames it onto `output`, and syncs the parent directory.
pub(crate) fn vacuum_into(
    conn: &Connection,
    source_path: &Path,
    output: &Path,
) -> Result<BackupReport, BackupError> {
    let parent = output_parent(output).ok_or_else(|| BackupError::InvalidOutput {
        path: output.to_owned(),
    })?;
    if output.is_dir() {
        return Err(BackupError::InvalidOutput {
            path: output.to_owned(),
        });
    }

    let version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|err| StoreError::Read {
            path: source_path.to_owned(),
            source: err,
        })?;
    if version > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            path: source_path.to_owned(),
            found: version,
            supported: SCHEMA_VERSION,
        }
        .into());
    }

    let (mesh, serial) = read_summary(conn, source_path, version)?;
    let staging = StagingDir::create(parent, "backup").map_err(|source| BackupError::Io {
        action: "creating staging directory in",
        path: parent.to_owned(),
        source,
    })?;
    let staged = staging.path().join("coord.db");
    let Some(target) = staged.to_str() else {
        return Err(BackupError::PathNotUtf8 { path: staged });
    };

    conn.execute("VACUUM INTO ?1", [target])
        .map_err(|source| BackupError::Vacuum {
            source_path: source_path.to_owned(),
            output: output.to_owned(),
            source,
        })?;

    fs::set_permissions(&staged, Permissions::from_mode(BACKUP_MODE)).map_err(|source| BackupError::Io {
        action: "setting mode 0600 on",
        path: staged.clone(),
        source,
    })?;
    let bytes = sync_file(&staged).map_err(|source| BackupError::Io {
        action: "syncing backup file",
        path: staged.clone(),
        source,
    })?;
    fs::rename(&staged, output).map_err(|source| BackupError::Io {
        action: "renaming backup to",
        path: output.to_owned(),
        source,
    })?;
    sync_dir(parent).map_err(|source| BackupError::Io {
        action: "syncing directory",
        path: parent.to_owned(),
        source,
    })?;

    Ok(BackupReport {
        output: output.to_owned(),
        bytes,
        mesh,
        serial,
    })
}

/// Encodes a [`Batch`] of signed objects into the `hpkcache` v1 wire format (DESIGN.md section 4.4).
pub fn encode_cache(batch: &Batch) -> Result<Vec<u8>, RestoreError> {
    let content = wire::Update {
        roster_path: batch.rosters.clone(),
        records: batch.records.clone(),
        freshness: batch.freshness.clone(),
        presence: None,
        server_time: 0,
        crls: batch.crls.clone(),
    }
    .encode_to_vec();
    let len = CACHE_HEADER_LEN.saturating_add(content.len());
    if len > MAX_CACHE_LEN {
        return Err(RestoreError::CacheEncodeTooLong {
            len,
            max: MAX_CACHE_LEN,
        });
    }
    let content_len = u32::try_from(content.len()).map_err(|_overflow| RestoreError::CacheEncodeTooLong {
        len,
        max: MAX_CACHE_LEN,
    })?;
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(CACHE_MAGIC);
    bytes.push(CACHE_VERSION);
    bytes.extend_from_slice(&[0; 3]);
    bytes.extend_from_slice(&content_len.to_be_bytes());
    bytes.extend_from_slice(&sha256::digest(&[&content]));
    bytes.extend_from_slice(&content);
    Ok(bytes)
}

/// Decodes and integrity-checks a `hpkcache` v1 byte slice (magic, version, length, SHA-256, protobuf).
///
/// This validates the container framing only; every signed object inside the returned [`Batch`] must still
/// be verified via [`TrustState::restore`].
pub fn decode_cache(bytes: &[u8], path: &Path) -> Result<Batch, RestoreError> {
    let path_owned = || path.to_owned();
    let Some((magic, rest)) = bytes.split_first_chunk::<8>() else {
        return Err(RestoreError::NotACache { path: path_owned() });
    };
    if magic != CACHE_MAGIC {
        return Err(RestoreError::NotACache { path: path_owned() });
    }
    let Some((&version, rest)) = rest.split_first() else {
        return Err(RestoreError::NotACache { path: path_owned() });
    };
    if version != CACHE_VERSION {
        return Err(RestoreError::UnknownCacheVersion {
            path: path_owned(),
            got: version,
            known: CACHE_VERSION,
        });
    }
    let length_err = |expected: usize| RestoreError::CacheLength {
        path: path_owned(),
        expected,
        got: bytes.len(),
    };
    let Some((_reserved, rest)) = rest.split_first_chunk::<3>() else {
        return Err(length_err(CACHE_HEADER_LEN));
    };
    let Some((content_len, rest)) = rest.split_first_chunk::<4>() else {
        return Err(length_err(CACHE_HEADER_LEN));
    };
    let Some((checksum, content)) = rest.split_first_chunk::<32>() else {
        return Err(length_err(CACHE_HEADER_LEN));
    };
    let content_len = usize::try_from(u32::from_be_bytes(*content_len)).unwrap_or(usize::MAX);
    if content.len() != content_len {
        return Err(length_err(CACHE_HEADER_LEN.saturating_add(content_len)));
    }
    if &sha256::digest(&[content]) != checksum {
        return Err(RestoreError::CacheChecksum { path: path_owned() });
    }
    let update = wire::Update::decode(content).map_err(|source| RestoreError::CacheDecode {
        path: path_owned(),
        source,
    })?;
    Ok(Batch {
        rosters: update.roster_path,
        records: update.records,
        freshness: update.freshness,
        crls: update.crls,
    })
}

/// Restores the coordinator database at `target_db` from an agent cache file at `cache_path` (DESIGN.md
/// sections 4.5 and 15.2).
///
/// The trusted `(mesh, anchor)` must come either from the caller (`mesh` and `anchor`) or from an existing
/// `mesh` row at `target_db`. The authority key is never read from the untrusted cache payload. Every
/// object in the cache is verified via [`TrustState::restore`]; any rejected object causes the restore to
/// fail without touching `target_db`.
pub fn restore_from_cache(
    cache_path: impl AsRef<Path>,
    target_db: impl AsRef<Path>,
    mesh: Option<MeshId>,
    anchor: Option<Anchor>,
    now: WallTime,
) -> Result<RestoreReport, RestoreError> {
    restore_from_cache_with_options(
        cache_path,
        target_db,
        mesh,
        anchor,
        now,
        RestoreOptions::default(),
    )
}

/// Like [`restore_from_cache`], with explicit [`RestoreOptions`] controlling anchor-swap and
/// rollback protection when `target_db` already exists.
pub fn restore_from_cache_with_options(
    cache_path: impl AsRef<Path>,
    target_db: impl AsRef<Path>,
    mesh: Option<MeshId>,
    anchor: Option<Anchor>,
    now: WallTime,
    options: RestoreOptions,
) -> Result<RestoreReport, RestoreError> {
    let cache_path = cache_path.as_ref();
    let target_db = target_db.as_ref();
    let (mesh, anchor) = resolve_cache_anchor(target_db, mesh, anchor)?;
    if let Anchor::AuthorityKey { key } | Anchor::PinnedRoster { signer: key, .. } = &anchor {
        check_signature_key(key).map_err(|source| RestoreError::InvalidKey { source })?;
    }

    let raw = read_bounded(cache_path, MAX_CACHE_LEN)?;
    let batch = decode_cache(&raw, cache_path)?;
    let objects = batch.clone();
    let (state, report) = TrustState::restore(mesh, anchor.clone(), batch);

    if let Some((rejected_count, first_reason)) = first_rejection(&report) {
        return Err(RestoreError::TamperedCache {
            path: cache_path.to_owned(),
            rejected: rejected_count,
            first_reason,
        });
    }
    if state.roster().is_none() {
        return Err(RestoreError::EmptyCache {
            path: cache_path.to_owned(),
        });
    }

    check_existing_target(
        target_db,
        mesh,
        &anchor,
        state.serial(),
        state.crl_number(),
        options,
    )?;
    let rosters = verified_rosters(&report, &objects.rosters, &state);
    install_restored_db(target_db, anchor, &state, &rosters, &[], now)?;

    Ok(RestoreReport {
        target: target_db.to_owned(),
        mesh,
        serial: state.serial(),
        issued_at: state.roster().map(|roster| roster.object().issued_at()),
        rosters: rosters.len(),
        records: state.records().count(),
        freshness: state.statements().count(),
        redemptions: 0,
        rejected: Rejected::default(),
    })
}

/// Cryptographically verifies a SQLite coordinator backup read-only without modifying any target
/// database (CORE-04).
pub fn verify_backup(
    backup_path: impl AsRef<Path>,
    expected_mesh: Option<MeshId>,
    expected_anchor: Option<Anchor>,
) -> Result<BackupVerification, RestoreError> {
    let backup_path = backup_path.as_ref();
    let loaded = load_and_verify_backup(backup_path, expected_mesh, expected_anchor)?;
    Ok(BackupVerification {
        mesh: loaded.mesh,
        anchor: loaded.anchor,
        serial: loaded.state.serial(),
        crl_number: loaded.state.crl_number(),
        rosters: loaded.rosters.len(),
        records: loaded.state.records().count(),
        freshness: loaded.state.statements().count(),
        redemptions: loaded.redemptions.len(),
        rejected: loaded.rejected,
    })
}

/// Restores the coordinator database at `target_db` from a SQLite backup at `backup_path` (DESIGN.md
/// sections 4.5 and 15.2).
///
/// The backup is opened read-only under SQLite defensive mode with `trusted_schema = OFF`, verified
/// against schema/size/row/BLOB caps, and every stored roster, node record, freshness statement,
/// CRL, and redemption is re-verified via [`TrustState::restore`] and invite credentials. If
/// `target_db` already exists, anchor swaps and serial/CRL rollbacks are refused unless explicitly
/// allowed via [`restore_from_backup_with_options`].
pub fn restore_from_backup(
    backup_path: impl AsRef<Path>,
    target_db: impl AsRef<Path>,
    expected_mesh: Option<MeshId>,
    expected_anchor: Option<Anchor>,
    now: WallTime,
) -> Result<RestoreReport, RestoreError> {
    restore_from_backup_with_options(
        backup_path,
        target_db,
        expected_mesh,
        expected_anchor,
        now,
        RestoreOptions::default(),
    )
}

/// Like [`restore_from_backup`], with explicit [`RestoreOptions`] controlling anchor-swap and
/// rollback protection when `target_db` already exists.
pub fn restore_from_backup_with_options(
    backup_path: impl AsRef<Path>,
    target_db: impl AsRef<Path>,
    expected_mesh: Option<MeshId>,
    expected_anchor: Option<Anchor>,
    now: WallTime,
    options: RestoreOptions,
) -> Result<RestoreReport, RestoreError> {
    let backup_path = backup_path.as_ref();
    let target_db = target_db.as_ref();
    let loaded = load_and_verify_backup(backup_path, expected_mesh, expected_anchor)?;

    check_existing_target(
        target_db,
        loaded.mesh,
        &loaded.anchor,
        loaded.state.serial(),
        loaded.state.crl_number(),
        options,
    )?;

    install_restored_db(
        target_db,
        loaded.anchor,
        &loaded.state,
        &loaded.rosters,
        &loaded.redemptions,
        now,
    )?;

    Ok(RestoreReport {
        target: target_db.to_owned(),
        mesh: loaded.mesh,
        serial: loaded.state.serial(),
        issued_at: loaded.state.roster().map(|roster| roster.object().issued_at()),
        rosters: loaded.rosters.len(),
        records: loaded.state.records().count(),
        freshness: loaded.state.statements().count(),
        redemptions: loaded.redemptions.len(),
        rejected: loaded.rejected,
    })
}

/// Verified contents extracted from a read-only SQLite backup.
struct VerifiedBackup {
    mesh: MeshId,
    anchor: Anchor,
    state: TrustState,
    rosters: Vec<Listed>,
    redemptions: Vec<HeldRedemption>,
    rejected: Rejected,
}

/// Opens, hardens, bounds-checks, and cryptographically verifies a SQLite backup file.
fn load_and_verify_backup(
    backup_path: &Path,
    expected_mesh: Option<MeshId>,
    expected_anchor: Option<Anchor>,
) -> Result<VerifiedBackup, RestoreError> {
    let (conn, row) = open_backup_for_restore(backup_path, expected_mesh, expected_anchor)?;

    let mesh_bytes = row.mesh.as_bytes().as_slice();
    let has_crl_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'crl'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map_err(|source| StoreError::Read {
            path: backup_path.to_owned(),
            source,
        })?
        .is_some();
    let crls = if has_crl_table {
        read_raw_objects(
            &conn,
            backup_path,
            "crl",
            "SELECT key_id, alg, sig, payload FROM crl WHERE mesh_id = ?1 ORDER BY crl_number LIMIT ?2",
            mesh_bytes,
            SignedKind::Crl,
            MAX_BACKUP_CRL_ROWS,
        )?
    } else {
        Vec::new()
    };
    let batch = Batch {
        rosters: read_raw_objects(
            &conn,
            backup_path,
            "roster",
            "SELECT key_id, alg, sig, payload FROM roster WHERE mesh_id = ?1 ORDER BY serial, rowid LIMIT ?2",
            mesh_bytes,
            SignedKind::Roster,
            MAX_BACKUP_ROSTER_ROWS,
        )?,
        records: read_raw_objects(
            &conn,
            backup_path,
            "record",
            "SELECT key_id, alg, sig, payload FROM record WHERE mesh_id = ?1 ORDER BY node_id LIMIT ?2",
            mesh_bytes,
            SignedKind::NodeRecord,
            MAX_BACKUP_RECORD_ROWS,
        )?,
        freshness: read_raw_objects(
            &conn,
            backup_path,
            "freshness",
            "SELECT key_id, alg, sig, payload FROM freshness WHERE mesh_id = ?1 ORDER BY key_id LIMIT ?2",
            mesh_bytes,
            SignedKind::Freshness,
            MAX_BACKUP_FRESHNESS_ROWS,
        )?,
        crls,
    };
    let objects = batch.clone();
    let (state, report) = TrustState::restore(row.mesh, row.anchor.clone(), batch);

    let mut rejected = count_and_log_rejections(&report);
    if !objects.rosters.is_empty() && state.roster().is_none() {
        return Err(RestoreError::NoVerifiedRoster {
            path: backup_path.to_owned(),
            rejected: rejected.rosters,
        });
    }

    let (history, credentials) = history_of(&report, &objects.rosters);
    let rosters = merge_verified_rosters(history, &state);
    let (redemptions, bad_redemptions) = read_verified_redemptions(&conn, backup_path, &state, &credentials)?;
    rejected.enrolments = rejected.enrolments.saturating_add(bad_redemptions);

    Ok(VerifiedBackup {
        mesh: row.mesh,
        anchor: row.anchor,
        state,
        rosters,
        redemptions,
        rejected,
    })
}

/// Applies SQLite defensive hardening (`DEFENSIVE = true`, `TRUSTED_SCHEMA = false`, and SQLite
/// engine BLOB/attach/trigger/compound-select limits) and verifies that every `sqlite_schema`
/// object is a real `table` or `index` (zero views, triggers, or virtual tables, including DDL
/// obfuscated with newlines or SQL comments).
fn harden_readonly_backup_conn(conn: &Connection, path: &Path) -> Result<(), RestoreError> {
    let open_err = |source| StoreError::Open {
        path: path.to_owned(),
        source,
    };
    let read_err = |source| StoreError::Read {
        path: path.to_owned(),
        source,
    };
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(open_err)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(open_err)?;
    // Enforce SQLite engine limits so hostile backups cannot allocate huge strings/BLOBs in `mesh`
    // or `sqlite_schema`, attach auxiliary databases, fire triggers, or execute deep compounds.
    let blob_limit = i32::try_from(MAX_BACKUP_BLOB_BYTES).unwrap_or(i32::MAX);
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, blob_limit)
        .map_err(open_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(open_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0)
        .map_err(open_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 4)
        .map_err(open_err)?;

    let mut stmt = conn
        .prepare("SELECT type, name, COALESCE(sql, '') FROM sqlite_schema LIMIT ?1")
        .map_err(read_err)?;
    let rows = stmt
        .query_map([MAX_BACKUP_SCHEMA_ROWS.saturating_add(1)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(read_err)?;
    let mut seen: i64 = 0;
    for entry in rows {
        let (kind, name, sql) = entry.map_err(read_err)?;
        seen = seen.saturating_add(1);
        if seen > MAX_BACKUP_SCHEMA_ROWS {
            return Err(RestoreError::BackupRowLimitExceeded {
                path: path.to_owned(),
                table: "sqlite_schema",
                max: MAX_BACKUP_SCHEMA_ROWS,
            });
        }
        if kind != "table" && kind != "index" {
            return Err(RestoreError::DisallowedSchemaObject {
                path: path.to_owned(),
                kind,
                name,
            });
        }
        if kind == "table" && is_virtual_table_ddl(&sql) {
            return Err(RestoreError::DisallowedSchemaObject {
                path: path.to_owned(),
                kind: "virtual table".to_owned(),
                name,
            });
        }
    }
    Ok(())
}

/// Returns `true` when a `sqlite_schema.sql` table DDL declares a `VIRTUAL TABLE`, resilient to
/// arbitrary ASCII whitespace, newlines, `--` line comments, and `/* ... */` block comments.
fn is_virtual_table_ddl(sql: &str) -> bool {
    let mut cleaned = String::with_capacity(sql.len());
    let mut rest = sql.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'(' || b == b';' {
            break;
        }
        if b == b'-' && tail.first() == Some(&b'-') {
            rest = tail
                .iter()
                .position(|&c| c == b'\n')
                .and_then(|pos| tail.get(pos.saturating_add(1)..))
                .unwrap_or(&[]);
            cleaned.push(' ');
            continue;
        }
        if b == b'/' && tail.first() == Some(&b'*') {
            let after_open = tail.get(1..).unwrap_or(&[]);
            rest = after_open
                .windows(2)
                .position(|w| w == b"*/")
                .and_then(|pos| after_open.get(pos.saturating_add(2)..))
                .unwrap_or(&[]);
            cleaned.push(' ');
            continue;
        }
        cleaned.push(char::from(b));
        rest = tail;
    }
    let mut saw_create = false;
    let mut saw_virtual = false;
    for token in cleaned.split_ascii_whitespace() {
        if !saw_create && token.eq_ignore_ascii_case("CREATE") {
            saw_create = true;
            continue;
        }
        if saw_create && token.eq_ignore_ascii_case("VIRTUAL") {
            saw_virtual = true;
            continue;
        }
        if saw_virtual && token.eq_ignore_ascii_case("TABLE") {
            return true;
        }
    }
    false
}

/// Checks an existing `target_db` (if present) before overwriting it, refusing anchor/mesh swaps
/// and roster-serial or CRL-number rollbacks unless explicitly permitted in `options`.
fn check_existing_target(
    target_db: &Path,
    restored_mesh: MeshId,
    restored_anchor: &Anchor,
    restored_serial: Option<Serial>,
    restored_crl: Option<CrlNumber>,
    options: RestoreOptions,
) -> Result<(), RestoreError> {
    let meta = match fs::symlink_metadata(target_db) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(RestoreError::Read {
                path: target_db.to_owned(),
                source,
            });
        }
    };
    if !meta.file_type().is_file() {
        return Err(RestoreError::InvalidTarget {
            path: target_db.to_owned(),
        });
    }
    if meta.len() == 0 {
        return Ok(());
    }
    let conn = Connection::open_with_flags(
        target_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|source| StoreError::Open {
        path: target_db.to_owned(),
        source,
    })?;
    harden_readonly_backup_conn(&conn, target_db)?;
    let version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|source| StoreError::Read {
            path: target_db.to_owned(),
            source,
        })?;
    if version == 0 {
        return Ok(());
    }
    let Some(existing) = mesh_row(&conn, target_db)? else {
        return Ok(());
    };
    if !options.force_new_anchor {
        if existing.mesh != restored_mesh {
            return Err(RestoreError::MeshMismatch {
                path: target_db.to_owned(),
                found: restored_mesh,
                expected: existing.mesh,
            });
        }
        if existing.anchor != *restored_anchor {
            return Err(RestoreError::AnchorMismatch {
                path: target_db.to_owned(),
            });
        }
    }
    if !options.allow_rollback {
        let existing_serial = read_summary(&conn, target_db, version)?.1;
        if let Some(cur) = existing_serial
            && restored_serial.is_none_or(|next| next < cur)
        {
            return Err(RestoreError::RosterRollback {
                path: target_db.to_owned(),
                existing: cur,
                backup: restored_serial,
            });
        }
        let existing_crl = read_max_crl_number(&conn, target_db, existing.mesh)?;
        if let Some(cur) = existing_crl
            && restored_crl.is_none_or(|next| next < cur)
        {
            return Err(RestoreError::CrlRollback {
                path: target_db.to_owned(),
                existing: cur,
                backup: restored_crl,
            });
        }
    }
    Ok(())
}

/// Reads the highest stored `crl_number` for `mesh` if the `crl` table exists.
fn read_max_crl_number(
    conn: &Connection,
    path: &Path,
    mesh: MeshId,
) -> Result<Option<CrlNumber>, StoreError> {
    let read_err = |source| StoreError::Read {
        path: path.to_owned(),
        source,
    };
    let has_crl: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'crl'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map_err(read_err)?
        .is_some();
    if !has_crl {
        return Ok(None);
    }
    let max_blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT MAX(crl_number) FROM crl WHERE mesh_id = ?1",
            [mesh.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(read_err)?
        .flatten();
    Ok(max_blob
        .as_deref()
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map(|bytes| CrlNumber::from(u64::from_be_bytes(bytes))))
}

/// Opens a backup SQLite database read-only, enforces `symlink_metadata` file type & 256 MiB size
/// cap, applies defensive SQLite configuration + schema validation, and verifies its `mesh` row
/// against any caller-supplied expectations.
fn open_backup_for_restore(
    backup_path: &Path,
    expected_mesh: Option<MeshId>,
    expected_anchor: Option<Anchor>,
) -> Result<(Connection, store::MeshRow), RestoreError> {
    let meta = fs::symlink_metadata(backup_path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            RestoreError::MissingBackup {
                path: backup_path.to_owned(),
            }
        } else {
            RestoreError::Read {
                path: backup_path.to_owned(),
                source,
            }
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(RestoreError::InvalidBackupFile {
            path: backup_path.to_owned(),
        });
    }
    if meta.len() > MAX_BACKUP_FILE_BYTES {
        return Err(RestoreError::BackupTooLong {
            path: backup_path.to_owned(),
            len: meta.len(),
            max: MAX_BACKUP_FILE_BYTES,
        });
    }
    if let Some(Anchor::AuthorityKey { key } | Anchor::PinnedRoster { signer: key, .. }) = &expected_anchor {
        check_signature_key(key).map_err(|source| RestoreError::InvalidKey { source })?;
    }
    let conn = Connection::open_with_flags(
        backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|source| StoreError::Open {
        path: backup_path.to_owned(),
        source,
    })?;
    harden_readonly_backup_conn(&conn, backup_path)?;
    let version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|source| StoreError::Read {
            path: backup_path.to_owned(),
            source,
        })?;
    if version == 0 {
        return Err(RestoreError::EmptyBackupSchema {
            path: backup_path.to_owned(),
        });
    }
    if version > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            path: backup_path.to_owned(),
            found: version,
            supported: SCHEMA_VERSION,
        }
        .into());
    }
    let Some(row) = mesh_row(&conn, backup_path)? else {
        return Err(RestoreError::NoMeshInBackup {
            path: backup_path.to_owned(),
        });
    };
    if let Some(expected) = expected_mesh
        && row.mesh != expected
    {
        return Err(RestoreError::MeshMismatch {
            path: backup_path.to_owned(),
            found: row.mesh,
            expected,
        });
    }
    if let Some(expected) = expected_anchor
        && row.anchor != expected
    {
        return Err(RestoreError::AnchorMismatch {
            path: backup_path.to_owned(),
        });
    }
    Ok((conn, row))
}

/// Resolves `(MeshId, Anchor)` for `--from-cache`, falling back to an existing database's `mesh` row only
/// when the caller omitted them.
fn resolve_cache_anchor(
    target_db: &Path,
    mesh: Option<MeshId>,
    anchor: Option<Anchor>,
) -> Result<(MeshId, Anchor), RestoreError> {
    if let Some(mesh) = mesh
        && let Some(anchor) = anchor
    {
        return Ok((mesh, anchor));
    }
    if !target_db.exists() {
        return Err(RestoreError::MissingAnchor);
    }
    let conn = Connection::open_with_flags(
        target_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|source| StoreError::Open {
        path: target_db.to_owned(),
        source,
    })?;
    let Some(existing) = mesh_row(&conn, target_db)? else {
        return Err(RestoreError::MissingAnchor);
    };
    if let Some(wanted) = mesh
        && existing.mesh != wanted
    {
        return Err(RestoreError::MeshMismatch {
            path: target_db.to_owned(),
            found: existing.mesh,
            expected: wanted,
        });
    }
    if let Some(wanted) = anchor
        && existing.anchor != wanted
    {
        return Err(RestoreError::AnchorMismatch {
            path: target_db.to_owned(),
        });
    }
    Ok((existing.mesh, existing.anchor))
}

/// Writes the rebuilt database into a private `0700` staging directory beside `target_db`, sets mode
/// `0600`, syncs the file, removes any stale `-wal`/`-shm` sidecars, atomically renames it into place,
/// and syncs the parent directory.
fn install_restored_db(
    target_db: &Path,
    anchor: Anchor,
    state: &TrustState,
    rosters: &[Listed],
    redemptions: &[HeldRedemption],
    now: WallTime,
) -> Result<(), RestoreError> {
    let parent = output_parent(target_db).ok_or_else(|| RestoreError::InvalidTarget {
        path: target_db.to_owned(),
    })?;
    if target_db.is_dir() {
        return Err(RestoreError::InvalidTarget {
            path: target_db.to_owned(),
        });
    }
    let staging = StagingDir::create(parent, "restore").map_err(|source| RestoreError::Io {
        action: "creating staging directory in",
        path: parent.to_owned(),
        source,
    })?;
    let staged = staging.path().join("coord.db");
    write_restored_db(&staged, anchor, state, rosters, redemptions, now)?;
    fs::set_permissions(&staged, Permissions::from_mode(BACKUP_MODE)).map_err(|source| RestoreError::Io {
        action: "setting mode 0600 on",
        path: staged.clone(),
        source,
    })?;
    let _bytes = sync_file(&staged).map_err(|source| RestoreError::Io {
        action: "syncing restored database",
        path: staged.clone(),
        source,
    })?;
    // Clear stale WAL/SHM sidecars beside the target before renaming so SQLite does not replay old WAL
    // frames on top of the freshly restored database.
    remove_wal_sidecars(target_db)?;
    fs::rename(&staged, target_db).map_err(|source| RestoreError::Io {
        action: "renaming restored database to",
        path: target_db.to_owned(),
        source,
    })?;
    sync_dir(parent).map_err(|source| RestoreError::Io {
        action: "syncing directory",
        path: parent.to_owned(),
        source,
    })?;
    Ok(())
}

/// Removes `<path>-wal` and `<path>-shm` if present.
fn remove_wal_sidecars(target_db: &Path) -> Result<(), RestoreError> {
    for suffix in ["-wal", "-shm"] {
        let mut os = target_db.as_os_str().to_owned();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        if let Err(source) = fs::remove_file(&sidecar)
            && source.kind() != io::ErrorKind::NotFound
        {
            return Err(RestoreError::Io {
                action: "removing stale WAL sidecar",
                path: sidecar,
                source,
            });
        }
    }
    Ok(())
}

/// Reads a file up to `max_len` bytes, refusing files that exceed the bound before buffering them.
fn read_bounded(path: &Path, max_len: usize) -> Result<Vec<u8>, RestoreError> {
    let file = File::open(path).map_err(|source| RestoreError::Read {
        path: path.to_owned(),
        source,
    })?;
    let meta_len = file
        .metadata()
        .map_err(|source| RestoreError::Read {
            path: path.to_owned(),
            source,
        })?
        .len();
    let max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
    if meta_len > max_u64 {
        return Err(RestoreError::CacheTooLong {
            path: path.to_owned(),
            len: meta_len,
            max: max_len,
        });
    }
    let limit = max_u64.saturating_add(1);
    let mut bytes = Vec::with_capacity(usize::try_from(meta_len).unwrap_or(0));
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|source| RestoreError::Read {
            path: path.to_owned(),
            source,
        })?;
    if bytes.len() > max_len {
        return Err(RestoreError::CacheTooLong {
            path: path.to_owned(),
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            max: max_len,
        });
    }
    Ok(bytes)
}

/// Returns the total count of rejected objects and the first rejection message in `report`, if any.
fn first_rejection(report: &BatchReport) -> Option<(u64, String)> {
    let mut count = 0_u64;
    let mut first = None;
    for outcome in &report.rosters {
        if let Err(err) = outcome {
            count = count.saturating_add(1);
            if first.is_none() {
                first = Some(chain(err).to_string());
            }
        }
    }
    for outcome in &report.records {
        if let Err(err) = outcome {
            count = count.saturating_add(1);
            if first.is_none() {
                first = Some(chain(err).to_string());
            }
        }
    }
    for outcome in &report.freshness {
        if let Err(err) = outcome {
            count = count.saturating_add(1);
            if first.is_none() {
                first = Some(chain(err).to_string());
            }
        }
    }
    for outcome in &report.crls {
        if let Err(err) = outcome {
            count = count.saturating_add(1);
            if first.is_none() {
                first = Some(chain(err).to_string());
            }
        }
    }
    first.map(|reason| (count, reason))
}

/// Counts and logs rejected rows from a backup rebuild.
fn count_and_log_rejections(report: &BatchReport) -> Rejected {
    let mut rejected = Rejected::default();
    for outcome in &report.rosters {
        if let Err(err) = outcome {
            rejected.rosters = rejected.rosters.saturating_add(1);
            tracing::warn!(error = %chain(err), "unverified roster row in backup omitted");
        }
    }
    for outcome in &report.records {
        if let Err(err) = outcome {
            rejected.records = rejected.records.saturating_add(1);
            tracing::warn!(error = %chain(err), "unverified record row in backup omitted");
        }
    }
    for outcome in &report.freshness {
        if let Err(err) = outcome {
            rejected.freshness = rejected.freshness.saturating_add(1);
            tracing::warn!(error = %chain(err), "unverified freshness row in backup omitted");
        }
    }
    for outcome in &report.crls {
        if let Err(err) = outcome {
            rejected.crls = rejected.crls.saturating_add(1);
            tracing::warn!(error = %chain(err), "unverified CRL row in backup omitted");
        }
    }
    rejected
}

/// Collects all verified rosters accepted during restore in serial order.
fn verified_rosters(report: &BatchReport, raw: &[wire::Signed], state: &TrustState) -> Vec<Listed> {
    let (history, _) = history_of(report, raw);
    merge_verified_rosters(history, state)
}

/// Ensures every roster currently held by `state` is present alongside the verified history, without
/// duplicates.
fn merge_verified_rosters(mut history: Vec<Listed>, state: &TrustState) -> Vec<Listed> {
    let mut seen: BTreeSet<RosterHash> = history.iter().map(|entry| entry.hash).collect();
    for roster in state.rosters_since(Serial::from(0)) {
        let hash = roster_hash(roster.object());
        if seen.insert(hash) {
            history.push(Listed::of(roster.object(), roster.to_wire()));
        }
    }
    history.sort_by_key(|entry| (entry.serial, entry.hash));
    history
}

/// Reads signed envelopes from a backup table without trusting them, enforcing row-count and
/// BLOB-size SQL bounds before buffering rows into memory.
fn read_raw_objects(
    conn: &Connection,
    path: &Path,
    table: &'static str,
    sql: &str,
    mesh: &[u8],
    kind: SignedKind,
    row_limit: i64,
) -> Result<Vec<wire::Signed>, RestoreError> {
    let read_failed = |source| {
        RestoreError::Store(StoreError::Read {
            path: path.to_owned(),
            source,
        })
    };
    let blob_check_sql = format!(
        "SELECT 1 FROM {table} WHERE mesh_id = ?1 \
         AND (octet_length(payload) > ?2 OR octet_length(key_id) > ?3 OR octet_length(sig) > ?4) LIMIT 1"
    );
    let oversized_blob = conn
        .query_row(
            &blob_check_sql,
            params![
                mesh,
                MAX_BACKUP_BLOB_BYTES,
                MAX_BACKUP_KEY_ID_BYTES,
                MAX_BACKUP_SIG_BYTES
            ],
            |_| Ok(()),
        )
        .optional()
        .map_err(read_failed)?
        .is_some();
    if oversized_blob {
        return Err(RestoreError::BackupBlobTooLarge {
            path: path.to_owned(),
            table,
            max: MAX_BACKUP_BLOB_BYTES,
        });
    }
    let probe_limit = row_limit.saturating_add(1);
    let mut stmt = conn.prepare(sql).map_err(read_failed)?;
    let rows = stmt
        .query_map(params![mesh, probe_limit], |row| {
            Ok(wire::Signed {
                kind: u32::from(kind),
                key_id: row.get(0)?,
                alg: u32::try_from(row.get::<_, i64>(1)?).unwrap_or(u32::MAX),
                sig: row.get(2)?,
                payload: row.get(3)?,
            })
        })
        .map_err(read_failed)?;
    let collected = rows.collect::<Result<Vec<_>, _>>().map_err(read_failed)?;
    if i64::try_from(collected.len()).unwrap_or(i64::MAX) > row_limit {
        return Err(RestoreError::BackupRowLimitExceeded {
            path: path.to_owned(),
            table,
            max: row_limit,
        });
    }
    Ok(collected)
}

/// Reads and re-verifies `redemption` rows from a backup against the verified rosters' invite credentials.
fn read_verified_redemptions(
    conn: &Connection,
    path: &Path,
    state: &TrustState,
    credentials: &store::Credentials,
) -> Result<(Vec<HeldRedemption>, u64), RestoreError> {
    let read_failed = |source| {
        RestoreError::Store(StoreError::Read {
            path: path.to_owned(),
            source,
        })
    };
    let mesh = state.mesh_id();
    let oversized_blob = conn
        .query_row(
            "SELECT 1 FROM redemption WHERE mesh_id = ?1 \
             AND (octet_length(redemption) > ?2 OR octet_length(record) > ?2) LIMIT 1",
            params![mesh.as_bytes().as_slice(), MAX_BACKUP_BLOB_BYTES],
            |_| Ok(()),
        )
        .optional()
        .map_err(read_failed)?
        .is_some();
    if oversized_blob {
        return Err(RestoreError::BackupBlobTooLarge {
            path: path.to_owned(),
            table: "redemption",
            max: MAX_BACKUP_BLOB_BYTES,
        });
    }
    let probe_limit = MAX_BACKUP_REDEMPTION_ROWS.saturating_add(1);
    let rows: Vec<(i64, Vec<u8>, Vec<u8>, i64)> = {
        let mut stmt = conn
            .prepare(
                "SELECT node_id, redemption, record, stored_at FROM redemption WHERE mesh_id = ?1 \
                 ORDER BY node_id LIMIT ?2",
            )
            .map_err(read_failed)?;
        let mapped = stmt
            .query_map(params![mesh.as_bytes().as_slice(), probe_limit], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(read_failed)?;
        mapped.collect::<Result<_, _>>().map_err(read_failed)?
    };
    if i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_BACKUP_REDEMPTION_ROWS {
        return Err(RestoreError::BackupRowLimitExceeded {
            path: path.to_owned(),
            table: "redemption",
            max: MAX_BACKUP_REDEMPTION_ROWS,
        });
    }
    let mut verified = Vec::new();
    let mut rejected = 0_u64;
    for (node_id, redemption, record, stored_at) in rows {
        let stored_at = WallTime::from(u64::try_from(stored_at).unwrap_or(0));
        match reverify_redemption(mesh, credentials, node_id, &redemption, &record) {
            Ok((_node, redemption, record)) => {
                // Only keep redemptions that are still relevant (pending or confirmed awaiting record).
                if state.confirmation(&redemption) != Confirmation::Void {
                    verified.push(HeldRedemption::from_verified(
                        redemption, record, stored_at, false,
                    ));
                }
            }
            Err(fault) => {
                rejected = rejected.saturating_add(1);
                tracing::warn!(node_id, error = %chain(&fault), "unverified redemption in backup omitted");
            }
        }
    }
    Ok((verified, rejected))
}

/// Reads the optional mesh id and roster serial from a source database for [`BackupReport`].
fn read_summary(
    conn: &Connection,
    path: &Path,
    version: u32,
) -> Result<(Option<MeshId>, Option<Serial>), StoreError> {
    if version == 0 {
        return Ok((None, None));
    }
    let Some(row) = mesh_row(conn, path)? else {
        return Ok((None, None));
    };
    let serial_blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT roster_serial FROM mesh WHERE mesh_id = ?1",
            [row.mesh.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .map_err(|source| StoreError::Read {
            path: path.to_owned(),
            source,
        })?;
    let serial = serial_blob
        .as_deref()
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map(|bytes| Serial::from(u64::from_be_bytes(bytes)));
    Ok((Some(row.mesh), serial))
}

/// Returns the parent directory of `path`, mapping a bare filename like `"out.db"` to `"."`.
fn output_parent(path: &Path) -> Option<&Path> {
    let _file_name = path.file_name()?;
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        Some(Path::new("."))
    } else {
        Some(parent)
    }
}

/// Syncs a file to disk and returns its length in bytes.
fn sync_file(path: &Path) -> io::Result<u64> {
    let file = File::open(path)?;
    file.sync_all()?;
    Ok(file.metadata()?.len())
}

/// Syncs a directory so renames inside it are durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Private mode-`0700` staging directory removed automatically on drop.
struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(parent: &Path, tag: &str) -> io::Result<Self> {
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let mut hex = String::with_capacity(16);
        for byte in nonce {
            use std::fmt::Write as _;
            let _infallible = write!(hex, "{byte:02x}");
        }
        let path = parent.join(format!(".hopak-coord-{tag}-{hex}.tmp"));
        DirBuilder::new().mode(STAGING_DIR_MODE).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _best_effort = fs::remove_dir_all(&self.path);
    }
}
