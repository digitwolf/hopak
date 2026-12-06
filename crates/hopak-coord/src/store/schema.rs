//! The database schema and its numbered migrations (DESIGN.md section 4.5).
//!
//! The schema number is SQLite's `user_version`. Schema 0 is a database without our tables: a new file, or
//! one this code has never touched. Each migration runs in its own `BEGIN IMMEDIATE` transaction that also
//! sets the number, so a failed one leaves the database at the number before it. Before the first
//! migration runs on a database that holds anything, the database is copied with `VACUUM INTO`, because a
//! plain copy of a WAL database can miss committed transactions.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use hopak_proto::WallTime;
use rusqlite::{Connection, TransactionBehavior};

use crate::error::StoreError;

/// The schema this version writes and the newest it reads.
pub const SCHEMA_VERSION: u32 = 3;

/// Migration `n + 1` is `MIGRATIONS[n]`: it takes a database from schema `n` to schema `n + 1`.
///
/// Every row carries `mesh_id`. Numbers that can exceed `i64` (serials and sequence numbers, which are
/// `u64` on the wire) are stored as 8 bytes in big-endian order, so that comparing the blobs compares the
/// numbers. Signed objects are stored as their envelope fields, the payload exactly as it was received; the
/// table names the kind. Nothing read back from these tables is believed: every object is verified again
/// when the store is opened.
const MIGRATIONS: [&str; 3] = [
    r"
CREATE TABLE mesh (
    mesh_id BLOB PRIMARY KEY NOT NULL,
    anchor_kind INTEGER NOT NULL,
    anchor_key BLOB NOT NULL,
    pin_serial BLOB,
    pin_hash BLOB,
    generation INTEGER NOT NULL DEFAULT 0,
    roster_serial BLOB,
    roster_hash BLOB,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE roster (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    serial BLOB NOT NULL,
    hash BLOB NOT NULL,
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, hash)
) STRICT;
CREATE INDEX roster_by_serial ON roster (mesh_id, serial);

CREATE TABLE record (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    node_id INTEGER NOT NULL,
    seq BLOB NOT NULL,
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, node_id)
) STRICT;

CREATE TABLE freshness (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, key_id)
) STRICT;

CREATE TABLE redemption (
    mesh_id BLOB NOT NULL REFERENCES mesh (mesh_id),
    node_id INTEGER NOT NULL,
    redemption BLOB NOT NULL,
    record BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (mesh_id, node_id)
) STRICT;

CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    mesh_id BLOB NOT NULL,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    origin TEXT NOT NULL,
    kind INTEGER,
    key_id BLOB,
    reason TEXT NOT NULL,
    object BLOB
) STRICT;
",
    // Schema 2 (ISSUES #28): record the SHA-256 of an audited forged row's envelope so restarts do not
    // append duplicate audit rows, and index `audit` by `(mesh_id, id)` for bounded retention.
    r"
ALTER TABLE roster ADD COLUMN audited_hash BLOB;
ALTER TABLE record ADD COLUMN audited_hash BLOB;
ALTER TABLE freshness ADD COLUMN audited_hash BLOB;
CREATE INDEX audit_by_mesh_id ON audit (mesh_id, id);
",
    // Schema 3 (DESIGN.md section 3.6): store the active authority-signed mesh CRL per mesh.
    r"
CREATE TABLE crl (
    mesh_id BLOB PRIMARY KEY NOT NULL REFERENCES mesh (mesh_id),
    crl_number BLOB NOT NULL,
    key_id BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sig BLOB NOT NULL,
    payload BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    audited_hash BLOB
) STRICT;
",
];

const _: () = assert!(
    MIGRATIONS.len() == SCHEMA_VERSION as usize,
    "one migration per schema number"
);

/// Brings the database to [`SCHEMA_VERSION`], copying it first if it holds anything and is older.
///
/// Returns the path of that copy, if one was taken.
pub(crate) fn migrate(
    conn: &mut Connection,
    path: &Path,
    now: WallTime,
) -> Result<Option<PathBuf>, StoreError> {
    let found = user_version(conn, path)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            path: path.to_owned(),
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == SCHEMA_VERSION {
        return Ok(None);
    }
    let backup = if holds_anything(conn, path)? {
        Some(backup(conn, path, found, now)?)
    } else {
        None
    };
    for (index, sql) in MIGRATIONS.iter().enumerate() {
        let to = u32::try_from(index).map_or(u32::MAX, |index| index.saturating_add(1));
        let failed = |source| StoreError::Migrate {
            path: path.to_owned(),
            to,
            source,
        };
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        // Read again under the write lock: another process may have migrated in the meantime.
        let at: u32 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(failed)?;
        if at >= to {
            continue;
        }
        tx.execute_batch(sql).map_err(failed)?;
        tx.pragma_update(None, "user_version", to).map_err(failed)?;
        tx.commit().map_err(failed)?;
    }
    Ok(backup)
}

/// The schema number of the database.
fn user_version(conn: &Connection, path: &Path) -> Result<u32, StoreError> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|source| StoreError::Read {
            path: path.to_owned(),
            source,
        })
}

/// Whether the database holds any table, index, view or trigger.
fn holds_anything(conn: &Connection, path: &Path) -> Result<bool, StoreError> {
    let count: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .map_err(|source| StoreError::Read {
            path: path.to_owned(),
            source,
        })?;
    Ok(count > 0)
}

/// Copies the database with `VACUUM INTO` to `<path>.schema<found>-<now>.bak` beside it.
fn backup(conn: &Connection, path: &Path, found: u32, now: WallTime) -> Result<PathBuf, StoreError> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".schema{found}-{now}.bak"));
    let backup = PathBuf::from(name);
    let Some(target) = backup.to_str() else {
        return Err(StoreError::PathNotUtf8 { path: backup });
    };
    conn.execute("VACUUM INTO ?1", [target])
        .map_err(|source| StoreError::Backup {
            path: path.to_owned(),
            backup: backup.clone(),
            source,
        })?;
    // Enforce 0600 on pre-migration backups independent of process umask (CORE-13).
    if let Err(err) = fs::set_permissions(&backup, Permissions::from_mode(0o600)) {
        tracing::warn!(
            path = %backup.display(),
            error = %err,
            "setting mode 0600 on migration backup failed"
        );
    }
    Ok(backup)
}
