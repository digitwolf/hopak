//! Crash-consistent cached update state (`/var/lib/hopak/update-state.json`), exclusive update
//! locking (`/var/lib/hopak/updates/.lock`), and integrity-verified binary/package rollback
//! snapshots (`/var/lib/hopak/updates/rollback/`).
//!
//! `hopak status`, `hopak dash`, and `hopak-web` read the cached state file without making network
//! calls or touching `hopakd`'s sandbox. Every write uses a CSPRNG-suffixed private temporary file,
//! `fsync`, and atomic `rename`.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::crypto::{Sha384Digest, Sha384Hasher};

/// Default directory holding update state and rollback snapshots.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/hopak";

/// Filename of the cached update status document inside the state directory.
pub const UPDATE_STATE_FILENAME: &str = "update-state.json";

/// Subdirectory holding staged downloads, lockfile, and rollback snapshots (`0700`).
pub const UPDATES_SUBDIR: &str = "updates";

/// Filename of the non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` lock file.
pub const UPDATE_LOCK_FILENAME: &str = ".lock";

/// Filename of the retained currently-installed `.deb` package used for clean `dpkg` rollbacks.
pub const CURRENT_DEB_FILENAME: &str = "current.deb";

/// Filename of the previous `.deb` package captured inside `updates/rollback/`.
pub const PREVIOUS_DEB_FILENAME: &str = "previous.deb";

/// Maximum cached state JSON file size read from disk (64 KiB).
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

/// Names of the three Hopak Linux executables managed by the updater (strict allowlist).
pub const MANAGED_BINARIES: [&str; 3] = ["hopak", "hopakd", "hopak-coord"];

/// ELF file magic header (`\x7fELF`) verified before installing or rolling back a binary.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// Errors returned by update state persistence, locking, and rollback snapshot management.
#[derive(Debug, Error)]
pub enum StateError {
    /// Failed to create or access a directory.
    #[error("preparing update directory {path}")]
    Dir {
        /// Directory path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed to read, write, sync, or rename a state or rollback file.
    #[error("{op} {path}")]
    Io {
        /// Short operation verb (`reading`, `writing`, `syncing`, `renaming`).
        op: &'static str,
        /// File path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed to encode or decode JSON metadata.
    #[error("serializing update metadata at {path}")]
    Json {
        /// File path.
        path: PathBuf,
        /// Underlying serde JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// Another `hopak update` operation already holds the exclusive update lock.
    #[error("another hopak update is already in progress (lock held at {path})")]
    AlreadyLocked {
        /// Lock file path.
        path: PathBuf,
    },
    /// Generating OS randomness for staging/temp nonces failed.
    #[error("generating CSPRNG nonce for update staging path failed")]
    Randomness,
    /// No rollback snapshot exists on disk.
    #[error("no rollback snapshot found in {dir}")]
    NoRollback {
        /// Rollback directory checked.
        dir: PathBuf,
    },
    /// A rollback record contained a binary name outside [`MANAGED_BINARIES`] or an unsafe path.
    #[error("untrusted rollback entry {entry:?}: {reason}")]
    UntrustedRollbackEntry {
        /// Offending entry name or path.
        entry: String,
        /// Why the entry was refused.
        reason: &'static str,
    },
    /// A rollback binary or `.deb` failed `SHA-384` integrity verification against `rollback.json`.
    #[error("rollback integrity check failed for {entry}: expected {expected}, computed {actual}")]
    RollbackDigestMismatch {
        /// Binary or `.deb` filename.
        entry: String,
        /// Expected `SHA-384` hex recorded at capture time.
        expected: String,
        /// Actual `SHA-384` hex computed from disk.
        actual: String,
    },
    /// A staged or backed-up binary failed ELF validation.
    #[error("binary {path} failed ELF magic check")]
    InvalidElf {
        /// Invalid binary path.
        path: PathBuf,
    },
}

const _: () = {
    const fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<StateError>();
};

/// Exclusive non-blocking advisory lock (`flock(LOCK_EX | LOCK_NB)`) serializing update apply and
/// rollback operations across processes and concurrent in-process callers.
#[derive(Debug)]
pub struct UpdateLock {
    file: File,
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        // Explicitly unlock the open file description before closing so a concurrently `fork()`ed
        // child process (before `exec()` closes `O_CLOEXEC` descriptors) cannot keep the lock held.
        let _unlocked = self.file.unlock();
    }
}

impl UpdateLock {
    /// Acquires a non-blocking exclusive lock on `<state_dir>/updates/.lock`.
    pub fn try_acquire(state_dir: &Path) -> Result<Self, StateError> {
        let updates_dir = state_dir.join(UPDATES_SUBDIR);
        ensure_private_dir(&updates_dir)?;
        let lock_path = updates_dir.join(UPDATE_LOCK_FILENAME);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|source| StateError::Io {
                op: "opening lock file",
                path: lock_path.clone(),
                source,
            })?;
        let _perm = file.set_permissions(Permissions::from_mode(0o600));
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(StateError::AlreadyLocked { path: lock_path }),
            Err(TryLockError::Error(source)) => Err(StateError::Io {
                op: "locking",
                path: lock_path,
                source,
            }),
        }
    }
}

/// Generates a 64-bit OS CSPRNG lowercase hexadecimal nonce (16 hex characters) for staging
/// directories and atomic temporary filenames.
pub fn random_hex_nonce() -> Result<String, StateError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(|_err| StateError::Randomness)?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _infallible = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Creates `dir` (and any missing ancestors) with private `0700` permissions, tightening an
/// existing directory's mode to `0700` if needed.
pub fn ensure_private_dir(dir: &Path) -> Result<(), StateError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|source| StateError::Dir {
            path: dir.to_owned(),
            source,
        })?;
    fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|source| StateError::Dir {
        path: dir.to_owned(),
        source,
    })?;
    Ok(())
}

/// Install strategy detected or selected for this Linux host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallMethodKind {
    /// Debian/Ubuntu package managed by `dpkg` (`hopak_<ver>_<arch>.deb`).
    Deb,
    /// Cross-distro atomic binary replacement from `.tar.gz` bundle.
    Tarball,
}

impl InstallMethodKind {
    /// Canonical lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Tarball => "tarball",
        }
    }
}

/// Cryptographic verification state of the most recently checked GitHub release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// `ML-DSA-87` signature over `SHA384SUMS` verified under a trusted key.
    Verified,
    /// Release carries a `SHA384SUMS.mldsa87.sig` asset, but no trusted release key is configured locally.
    UnconfiguredKey,
    /// Release did not publish `SHA384SUMS` or `SHA384SUMS.mldsa87.sig`.
    MissingSignature,
    /// `ML-DSA-87` signature was present and failed verification.
    InvalidSignature,
}

impl SignatureStatus {
    /// Short human-readable status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "ml-dsa-87 verified",
            Self::UnconfiguredKey => "trusted release key not configured",
            Self::MissingSignature => "missing PQC signature assets",
            Self::InvalidSignature => "INVALID ML-DSA-87 signature",
        }
    }
}

/// Cached update state persisted at `/var/lib/hopak/update-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedUpdateState {
    /// Schema version (currently `1`).
    pub schema: u32,
    /// Official GitHub repository (`owner/repo`).
    pub repository: String,
    /// Version of `hopak` running when this state was recorded.
    pub current_version: String,
    /// Latest release version discovered from GitHub (without leading `v`), if any.
    pub latest_version: Option<String>,
    /// GitHub release tag (e.g. `v0.2.0`), if any.
    pub latest_tag: Option<String>,
    /// Monotonic high-water mark of the highest `ML-DSA-87`-verified version ever observed
    /// (prevents superseded-`latest` downgrade attacks).
    #[serde(default)]
    pub highest_seen_version: Option<String>,
    /// Monotonic high-water mark of the newest `# hopak-issued-at` signed timestamp ever observed.
    #[serde(default)]
    pub highest_manifest_issued_at: Option<u64>,
    /// Signed `# hopak-issued-at` Unix timestamp of the most recently verified manifest, if present.
    #[serde(default)]
    pub manifest_issued_at: Option<u64>,
    /// Whether `latest_version > current_version`.
    pub update_available: bool,
    /// `ML-DSA-87` verification status of the latest release manifest.
    pub signature_status: SignatureStatus,
    /// Fingerprint of the `ML-DSA-87` key that verified the release manifest, if verified.
    pub signing_key_fingerprint: Option<String>,
    /// Negotiated TLS 1.3 cipher/key-exchange posture (e.g. `TLSv1.3 / X25519MLKEM768`).
    pub pqc_tls_posture: Option<String>,
    /// Release HTML URL on GitHub.
    pub release_url: Option<String>,
    /// RFC 3339 publication timestamp reported by GitHub.
    pub published_at: Option<String>,
    /// Unix timestamp (seconds) of the most recent check.
    pub last_checked_at: Option<u64>,
    /// Unix timestamp (seconds) of the most recent applied update or rollback.
    pub last_applied_at: Option<u64>,
    /// Short description of the last update action outcome.
    pub last_outcome: Option<String>,
    /// Detected install method (`deb` or `tarball`).
    pub install_method: Option<InstallMethodKind>,
    /// Previous version available for `hopak update rollback`, if a snapshot exists.
    pub rollback_version: Option<String>,
}

impl CachedUpdateState {
    /// Current schema revision.
    pub const SCHEMA: u32 = 1;

    /// Returns the default path to `update-state.json` under `state_dir`.
    pub fn path_in(state_dir: &Path) -> PathBuf {
        state_dir.join(UPDATE_STATE_FILENAME)
    }
}

/// Metadata stored inside `/var/lib/hopak/updates/rollback/rollback.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRecord {
    /// Version that was installed prior to the upgrade.
    pub previous_version: String,
    /// Version that replaced it.
    pub target_version: String,
    /// Unix timestamp (seconds) when the backup was captured.
    pub created_at: u64,
    /// Install method used during the upgrade.
    pub method: InstallMethodKind,
    /// Directory where the binaries were backed up from (typically `/usr/bin`).
    pub bin_dir: PathBuf,
    /// Names of binaries saved inside the rollback directory (strictly in [`MANAGED_BINARIES`]).
    pub saved_binaries: Vec<String>,
    /// Per-binary lowercase `SHA-384` hex digests verified before restoring any rollback binary.
    #[serde(default)]
    pub binary_sha384: BTreeMap<String, String>,
    /// Optional cached previous `.deb` file path (inside `updates/rollback/`).
    pub previous_deb: Option<PathBuf>,
    /// Lowercase `SHA-384` hex digest of `previous_deb` when present.
    #[serde(default)]
    pub previous_deb_sha384: Option<String>,
}

/// Reads the cached update state file if it exists and is valid, returning `None` if absent or
/// unreadable (so `hopak status` and `hopak dash` degrade gracefully).
pub fn read_cached_state(path: &Path) -> Option<CachedUpdateState> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_STATE_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Atomically writes `state` to `path` via a CSPRNG temp file + `fsync` + `rename` + parent dir
/// `fsync`.
pub fn write_cached_state(path: &Path, state: &CachedUpdateState) -> Result<(), StateError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| StateError::Dir {
        path: parent.to_owned(),
        source,
    })?;
    let json = serde_json::to_vec_pretty(state).map_err(|source| StateError::Json {
        path: path.to_owned(),
        source,
    })?;
    atomic_write_file(path, &json, 0o644)
}

/// Returns the private `0700` staging directory under `state_dir`.
pub fn staging_dir_in(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATES_SUBDIR).join("staging")
}

/// Returns the private `0700` rollback snapshot directory under `state_dir`.
pub fn rollback_dir_in(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATES_SUBDIR).join("rollback")
}

/// Returns the retained current `.deb` cache path under `state_dir`.
pub fn current_deb_path_in(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATES_SUBDIR).join(CURRENT_DEB_FILENAME)
}

/// Retains a verified installed `.deb` package at `<state_dir>/updates/current.deb` (`0600`) so the
/// next upgrade can capture it into `updates/rollback/previous.deb` for clean `dpkg` rollback.
pub fn cache_installed_deb(state_dir: &Path, deb_path: &Path) -> Result<Sha384Digest, StateError> {
    let updates_dir = state_dir.join(UPDATES_SUBDIR);
    ensure_private_dir(&updates_dir)?;
    let dst = current_deb_path_in(state_dir);
    let nonce = random_hex_nonce()?;
    let tmp = updates_dir.join(format!(".{CURRENT_DEB_FILENAME}.tmp.{nonce}"));
    let digest = copy_file_synced_sha384(deb_path, &tmp, 0o600)?;
    fs::rename(&tmp, &dst).map_err(|source| {
        let _cleanup = fs::remove_file(&tmp);
        StateError::Io {
            op: "renaming cached deb",
            path: dst.clone(),
            source,
        }
    })?;
    sync_dir(&updates_dir)?;
    Ok(digest)
}

/// Reads the existing rollback metadata, if present.
pub fn read_rollback_record(state_dir: &Path) -> Result<Option<RollbackRecord>, StateError> {
    let dir = rollback_dir_in(state_dir);
    let meta_path = dir.join("rollback.json");
    let meta = match fs::symlink_metadata(&meta_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StateError::Io {
                op: "stat",
                path: meta_path,
                source,
            });
        }
    };
    if !meta.is_file() || meta.len() > MAX_STATE_FILE_BYTES {
        return Err(StateError::UntrustedRollbackEntry {
            entry: meta_path.display().to_string(),
            reason: "rollback.json is not a bounded regular file",
        });
    }
    let bytes = fs::read(&meta_path).map_err(|source| StateError::Io {
        op: "reading",
        path: meta_path.clone(),
        source,
    })?;
    let rec = serde_json::from_slice(&bytes).map_err(|source| StateError::Json {
        path: meta_path,
        source,
    })?;
    Ok(Some(rec))
}

/// Snapshots currently installed binaries (with per-binary `SHA-384` digests) from `bin_dir` into
/// `<state_dir>/updates/rollback/` (`0700`), and retains any cached prior `.deb` for `dpkg`
/// rollback.
pub fn capture_rollback_snapshot(
    state_dir: &Path,
    bin_dir: &Path,
    previous_version: &str,
    target_version: &str,
    method: InstallMethodKind,
    now_unix: u64,
) -> Result<RollbackRecord, StateError> {
    let dir = rollback_dir_in(state_dir);
    ensure_private_dir(&dir)?;
    let mut saved_binaries = Vec::new();
    let mut binary_sha384 = BTreeMap::new();
    for bin_name in MANAGED_BINARIES {
        let src = bin_dir.join(bin_name);
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if !src_meta.is_file() {
            continue;
        }
        let dst = dir.join(bin_name);
        let nonce = random_hex_nonce()?;
        let tmp = dir.join(format!(".{bin_name}.tmp.{nonce}"));
        let digest = copy_file_synced_sha384(&src, &tmp, 0o755)?;
        fs::rename(&tmp, &dst).map_err(|source| {
            let _cleanup = fs::remove_file(&tmp);
            StateError::Io {
                op: "renaming rollback binary",
                path: dst.clone(),
                source,
            }
        })?;
        saved_binaries.push(bin_name.to_owned());
        binary_sha384.insert(bin_name.to_owned(), digest.to_hex());
    }

    let (previous_deb, previous_deb_sha384) = if method == InstallMethodKind::Deb {
        let cached_deb = current_deb_path_in(state_dir);
        if fs::symlink_metadata(&cached_deb).is_ok_and(|m| m.is_file()) {
            let dst_deb = dir.join(PREVIOUS_DEB_FILENAME);
            let nonce = random_hex_nonce()?;
            let tmp_deb = dir.join(format!(".{PREVIOUS_DEB_FILENAME}.tmp.{nonce}"));
            let deb_digest = copy_file_synced_sha384(&cached_deb, &tmp_deb, 0o600)?;
            fs::rename(&tmp_deb, &dst_deb).map_err(|source| {
                let _cleanup = fs::remove_file(&tmp_deb);
                StateError::Io {
                    op: "renaming rollback deb",
                    path: dst_deb.clone(),
                    source,
                }
            })?;
            (Some(dst_deb), Some(deb_digest.to_hex()))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let record = RollbackRecord {
        previous_version: previous_version.to_owned(),
        target_version: target_version.to_owned(),
        created_at: now_unix,
        method,
        bin_dir: bin_dir.to_owned(),
        saved_binaries,
        binary_sha384,
        previous_deb,
        previous_deb_sha384,
    };
    let meta_path = dir.join("rollback.json");
    let json = serde_json::to_vec_pretty(&record).map_err(|source| StateError::Json {
        path: meta_path.clone(),
        source,
    })?;
    atomic_write_file(&meta_path, &json, 0o600)?;
    Ok(record)
}

/// Validates and returns the cached previous `.deb` path if `record` is a `.deb` rollback carrying
/// a `SHA-384`-verified package inside `<state_dir>/updates/rollback/`.
pub fn verified_rollback_deb(
    state_dir: &Path,
    record: &RollbackRecord,
) -> Result<Option<PathBuf>, StateError> {
    let Some(ref deb_path) = record.previous_deb else {
        return Ok(None);
    };
    let rollback_dir = rollback_dir_in(state_dir);
    let expected_path = rollback_dir.join(PREVIOUS_DEB_FILENAME);
    if deb_path != &expected_path {
        return Err(StateError::UntrustedRollbackEntry {
            entry: deb_path.display().to_string(),
            reason: "previous_deb path escapes rollback directory",
        });
    }
    let meta = fs::symlink_metadata(deb_path).map_err(|source| StateError::Io {
        op: "stat",
        path: deb_path.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(StateError::UntrustedRollbackEntry {
            entry: deb_path.display().to_string(),
            reason: "previous_deb is not a regular file",
        });
    }
    let expected_hex =
        record
            .previous_deb_sha384
            .as_deref()
            .ok_or_else(|| StateError::UntrustedRollbackEntry {
                entry: PREVIOUS_DEB_FILENAME.to_owned(),
                reason: "previous_deb missing recorded SHA-384 digest",
            })?;
    verify_file_sha384(deb_path, PREVIOUS_DEB_FILENAME, expected_hex)?;
    Ok(Some(deb_path.clone()))
}

/// Verifies every binary listed in `rollback.json` against [`MANAGED_BINARIES`], ELF magic, and
/// its recorded `SHA-384` digest before restoring back into `bin_dir` using atomic CSPRNG temp
/// file + `fsync` + `rename`.
pub fn restore_rollback_snapshot(state_dir: &Path) -> Result<RollbackRecord, StateError> {
    let dir = rollback_dir_in(state_dir);
    let Some(record) = read_rollback_record(state_dir)? else {
        return Err(StateError::NoRollback { dir });
    };
    // Verify ALL rollback entries BEFORE mutating any live binary so a partial/tampered snapshot
    // never leaves mixed versions on disk.
    let mut verified_paths = Vec::with_capacity(record.saved_binaries.len());
    for bin_name in &record.saved_binaries {
        if !MANAGED_BINARIES.contains(&bin_name.as_str()) {
            return Err(StateError::UntrustedRollbackEntry {
                entry: bin_name.clone(),
                reason: "binary name is not in MANAGED_BINARIES allowlist",
            });
        }
        let expected_hex =
            record
                .binary_sha384
                .get(bin_name)
                .ok_or_else(|| StateError::UntrustedRollbackEntry {
                    entry: bin_name.clone(),
                    reason: "rollback.json missing SHA-384 digest for binary",
                })?;
        let backup_path = dir.join(bin_name);
        let meta = fs::symlink_metadata(&backup_path).map_err(|source| StateError::Io {
            op: "lstat",
            path: backup_path.clone(),
            source,
        })?;
        if !meta.is_file() {
            return Err(StateError::UntrustedRollbackEntry {
                entry: bin_name.clone(),
                reason: "rollback binary is not a regular file",
            });
        }
        verify_elf_file(&backup_path)?;
        verify_file_sha384(&backup_path, bin_name, expected_hex)?;
        verified_paths.push((bin_name.as_str(), backup_path));
    }
    for (bin_name, backup_path) in verified_paths {
        let dst_path = record.bin_dir.join(bin_name);
        atomic_install_binary(&backup_path, &dst_path)?;
    }
    Ok(record)
}

/// Checks that `path` is a regular file beginning with the 4-byte ELF magic header.
pub fn verify_elf_file(path: &Path) -> Result<(), StateError> {
    let mut file = File::open(path).map_err(|source| StateError::Io {
        op: "opening",
        path: path.to_owned(),
        source,
    })?;
    let mut header = [0_u8; 4];
    file.read_exact(&mut header).map_err(|source| StateError::Io {
        op: "reading",
        path: path.to_owned(),
        source,
    })?;
    if header != ELF_MAGIC {
        return Err(StateError::InvalidElf {
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// Atomically installs executable `src` into `dst` via a CSPRNG-suffixed sibling temp file,
/// `fsync`, `rename`, and parent directory `fsync`.
pub fn atomic_install_binary(src: &Path, dst: &Path) -> Result<(), StateError> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("hopak-bin");
    let nonce = random_hex_nonce()?;
    let tmp = parent.join(format!(".{file_name}.hopak-update.{nonce}"));
    let _digest = copy_file_synced_sha384(src, &tmp, 0o755)?;
    fs::rename(&tmp, dst).map_err(|source| {
        let _cleanup = fs::remove_file(&tmp);
        StateError::Io {
            op: "renaming",
            path: dst.to_owned(),
            source,
        }
    })?;
    sync_dir(parent)
}

/// Atomically writes `bytes` to `path` with Unix permissions `mode` using a CSPRNG temp file
/// created exclusively (`create_new(true)`).
pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StateError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let nonce = random_hex_nonce()?;
    let tmp = parent.join(format!(".{name}.tmp.{nonce}"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|source| StateError::Io {
            op: "creating",
            path: tmp.clone(),
            source,
        })?;
    let write_res = (|| -> Result<(), StateError> {
        file.set_permissions(Permissions::from_mode(mode))
            .map_err(|source| StateError::Io {
                op: "chmod",
                path: tmp.clone(),
                source,
            })?;
        file.write_all(bytes).map_err(|source| StateError::Io {
            op: "writing",
            path: tmp.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| StateError::Io {
            op: "syncing",
            path: tmp.clone(),
            source,
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _cleanup = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path).map_err(|source| {
        let _cleanup = fs::remove_file(&tmp);
        StateError::Io {
            op: "renaming",
            path: path.to_owned(),
            source,
        }
    })?;
    sync_dir(parent)
}

fn verify_file_sha384(path: &Path, entry: &str, expected_hex: &str) -> Result<(), StateError> {
    let expected =
        Sha384Digest::from_hex(expected_hex).map_err(|_err| StateError::UntrustedRollbackEntry {
            entry: entry.to_owned(),
            reason: "malformed SHA-384 hex digest in rollback.json",
        })?;
    let actual = compute_file_sha384(path)?;
    if !actual.ct_eq(&expected) {
        return Err(StateError::RollbackDigestMismatch {
            entry: entry.to_owned(),
            expected: expected.to_hex(),
            actual: actual.to_hex(),
        });
    }
    Ok(())
}

fn compute_file_sha384(path: &Path) -> Result<Sha384Digest, StateError> {
    let mut file = File::open(path).map_err(|source| StateError::Io {
        op: "opening",
        path: path.to_owned(),
        source,
    })?;
    let mut hasher = Sha384Hasher::new();
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|source| StateError::Io {
            op: "reading",
            path: path.to_owned(),
            source,
        })?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(hasher.finalize())
}

fn copy_file_synced_sha384(src: &Path, dst: &Path, mode: u32) -> Result<Sha384Digest, StateError> {
    let mut input = File::open(src).map_err(|source| StateError::Io {
        op: "opening",
        path: src.to_owned(),
        source,
    })?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(dst)
        .map_err(|source| StateError::Io {
            op: "creating",
            path: dst.to_owned(),
            source,
        })?;
    let mut hasher = Sha384Hasher::new();
    let mut buf = [0_u8; 16 * 1024];
    let copy_res = (|| -> Result<(), StateError> {
        output
            .set_permissions(Permissions::from_mode(mode))
            .map_err(|source| StateError::Io {
                op: "chmod",
                path: dst.to_owned(),
                source,
            })?;
        loop {
            let n = input.read(&mut buf).map_err(|source| StateError::Io {
                op: "reading",
                path: src.to_owned(),
                source,
            })?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                output.write_all(chunk).map_err(|source| StateError::Io {
                    op: "copying",
                    path: dst.to_owned(),
                    source,
                })?;
                hasher.update(chunk);
            }
        }
        output.sync_all().map_err(|source| StateError::Io {
            op: "syncing",
            path: dst.to_owned(),
            source,
        })?;
        Ok(())
    })();
    drop(output);
    if let Err(err) = copy_res {
        let _cleanup = fs::remove_file(dst);
        return Err(err);
    }
    Ok(hasher.finalize())
}

fn sync_dir(dir: &Path) -> Result<(), StateError> {
    let handle = File::open(dir).map_err(|source| StateError::Io {
        op: "opening directory",
        path: dir.to_owned(),
        source,
    })?;
    handle.sync_all().map_err(|source| StateError::Io {
        op: "syncing directory",
        path: dir.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_state_roundtrip_and_rollback_restore_with_sha384_and_allowlist() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_path = CachedUpdateState::path_in(tmp.path());
        let state = CachedUpdateState {
            schema: CachedUpdateState::SCHEMA,
            repository: "digitwolf/hopak".to_owned(),
            current_version: "0.1.0".to_owned(),
            latest_version: Some("0.2.0".to_owned()),
            latest_tag: Some("v0.2.0".to_owned()),
            highest_seen_version: Some("0.2.0".to_owned()),
            highest_manifest_issued_at: Some(1_800_000_000),
            manifest_issued_at: Some(1_800_000_000),
            update_available: true,
            signature_status: SignatureStatus::Verified,
            signing_key_fingerprint: Some("ABCD1234ABCD1234ABCD1234ABCD1234".to_owned()),
            pqc_tls_posture: Some("TLSv1.3 / X25519MLKEM768".to_owned()),
            release_url: Some("https://github.com/digitwolf/hopak/releases/tag/v0.2.0".to_owned()),
            published_at: Some("2026-12-05T00:00:00Z".to_owned()),
            last_checked_at: Some(1_800_000_000),
            last_applied_at: None,
            last_outcome: Some("update available".to_owned()),
            install_method: Some(InstallMethodKind::Tarball),
            rollback_version: None,
        };
        write_cached_state(&state_path, &state).expect("write state");
        let loaded = read_cached_state(&state_path).expect("read state");
        assert_eq!(loaded, state);

        // Capture rollback of fake ELF binaries, verify 0700 dir + SHA-384 digests, then restore.
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        let orig_bytes = b"\x7fELF-old-v0.1.0";
        let new_bytes = b"\x7fELF-new-v0.2.0";
        for name in MANAGED_BINARIES {
            fs::write(bin_dir.join(name), orig_bytes).expect("write old bin");
        }
        let rec = capture_rollback_snapshot(
            tmp.path(),
            &bin_dir,
            "0.1.0",
            "0.2.0",
            InstallMethodKind::Tarball,
            1_800_000_001,
        )
        .expect("capture rollback");
        assert_eq!(rec.saved_binaries.len(), 3);
        assert_eq!(rec.binary_sha384.len(), 3);
        let rb_mode = fs::symlink_metadata(rollback_dir_in(tmp.path()))
            .expect("stat rollback dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rb_mode, 0o700, "rollback dir must be 0700");

        for name in MANAGED_BINARIES {
            fs::write(bin_dir.join(name), new_bytes).expect("write new bin");
        }
        let restored = restore_rollback_snapshot(tmp.path()).expect("restore rollback");
        assert_eq!(restored.previous_version, "0.1.0");
        for name in MANAGED_BINARIES {
            assert_eq!(fs::read(bin_dir.join(name)).expect("read restored"), orig_bytes);
        }

        // UPD-04: Tampered rollback binary MUST fail SHA-384 verification before restoring.
        fs::write(rollback_dir_in(tmp.path()).join("hopak"), b"\x7fELF-tampered").expect("tamper");
        let err = restore_rollback_snapshot(tmp.path()).unwrap_err();
        assert!(
            matches!(err, StateError::RollbackDigestMismatch { .. }),
            "expected RollbackDigestMismatch, got: {err:?}"
        );

        // UPD-04: Untrusted binary name outside MANAGED_BINARIES MUST be rejected.
        let mut bad_rec = rec;
        bad_rec.saved_binaries = vec!["../evil".to_owned()];
        atomic_write_file(
            &rollback_dir_in(tmp.path()).join("rollback.json"),
            &serde_json::to_vec(&bad_rec).unwrap(),
            0o600,
        )
        .unwrap();
        let err = restore_rollback_snapshot(tmp.path()).unwrap_err();
        assert!(
            matches!(err, StateError::UntrustedRollbackEntry { .. }),
            "expected UntrustedRollbackEntry, got: {err:?}"
        );
    }

    #[test]
    fn update_lock_blocks_concurrent_acquisition_and_releases_on_drop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lock1 = UpdateLock::try_acquire(tmp.path()).expect("acquire first lock");
        let second = UpdateLock::try_acquire(tmp.path());
        assert!(
            matches!(second, Err(StateError::AlreadyLocked { .. })),
            "expected AlreadyLocked, got: {second:?}"
        );
        drop(lock1);
        let _lock2 = UpdateLock::try_acquire(tmp.path()).expect("re-acquire after drop");
    }
}
