//! Crash-consistent cached update state (`/var/lib/hopak/update-state.json`) and binary/package
//! rollback snapshots (`/var/lib/hopak/updates/rollback/`).
//!
//! `hopak status`, `hopak dash`, and `hopak-web` read the cached state file without making network
//! calls or touching `hopakd`'s sandbox. Every write uses a private temporary file, `fsync`, and
//! atomic `rename`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default directory holding update state and rollback snapshots.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/hopak";

/// Filename of the cached update status document inside the state directory.
pub const UPDATE_STATE_FILENAME: &str = "update-state.json";

/// Subdirectory holding staged downloads and rollback snapshots.
pub const UPDATES_SUBDIR: &str = "updates";

/// Maximum cached state JSON file size read from disk (64 KiB).
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

/// Names of the three Hopak Linux executables managed by the updater.
pub const MANAGED_BINARIES: [&str; 3] = ["hopak", "hopakd", "hopak-coord"];

/// ELF file magic header (`\x7fELF`) verified before installing or rolling back a binary.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// Errors returned by update state persistence and rollback snapshot management.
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
    /// No rollback snapshot exists on disk.
    #[error("no rollback snapshot found in {dir}")]
    NoRollback {
        /// Rollback directory checked.
        dir: PathBuf,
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
    /// Names of binaries saved inside the rollback directory.
    pub saved_binaries: Vec<String>,
    /// Optional cached previous `.deb` file path (if available).
    pub previous_deb: Option<PathBuf>,
}

/// Reads the cached update state file if it exists and is valid, returning `None` if absent or
/// unreadable (so `hopak status` and `hopak dash` degrade gracefully).
pub fn read_cached_state(path: &Path) -> Option<CachedUpdateState> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_STATE_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Atomically writes `state` to `path` via a temp file + `fsync` + `rename` + parent dir `fsync`.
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

/// Returns the rollback snapshot directory under `state_dir`.
pub fn rollback_dir_in(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATES_SUBDIR).join("rollback")
}

/// Reads the existing rollback metadata, if present.
pub fn read_rollback_record(state_dir: &Path) -> Result<Option<RollbackRecord>, StateError> {
    let dir = rollback_dir_in(state_dir);
    let meta_path = dir.join("rollback.json");
    if !meta_path.exists() {
        return Ok(None);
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

/// Snapshots currently installed binaries from `bin_dir` into `<state_dir>/updates/rollback/`.
pub fn capture_rollback_snapshot(
    state_dir: &Path,
    bin_dir: &Path,
    previous_version: &str,
    target_version: &str,
    method: InstallMethodKind,
    now_unix: u64,
) -> Result<RollbackRecord, StateError> {
    let dir = rollback_dir_in(state_dir);
    fs::create_dir_all(&dir).map_err(|source| StateError::Dir {
        path: dir.clone(),
        source,
    })?;
    let mut saved_binaries = Vec::new();
    for bin_name in MANAGED_BINARIES {
        let src = bin_dir.join(bin_name);
        if !src.is_file() {
            continue;
        }
        let dst = dir.join(bin_name);
        copy_file_synced(&src, &dst, 0o755)?;
        saved_binaries.push(bin_name.to_owned());
    }
    let record = RollbackRecord {
        previous_version: previous_version.to_owned(),
        target_version: target_version.to_owned(),
        created_at: now_unix,
        method,
        bin_dir: bin_dir.to_owned(),
        saved_binaries,
        previous_deb: None,
    };
    let meta_path = dir.join("rollback.json");
    let json = serde_json::to_vec_pretty(&record).map_err(|source| StateError::Json {
        path: meta_path.clone(),
        source,
    })?;
    atomic_write_file(&meta_path, &json, 0o600)?;
    Ok(record)
}

/// Restores every binary saved in `<state_dir>/updates/rollback/` back into its original `bin_dir`
/// using atomic temp-file + `fsync` + `rename`.
pub fn restore_rollback_snapshot(state_dir: &Path) -> Result<RollbackRecord, StateError> {
    let dir = rollback_dir_in(state_dir);
    let Some(record) = read_rollback_record(state_dir)? else {
        return Err(StateError::NoRollback { dir });
    };
    for bin_name in &record.saved_binaries {
        let backup_path = dir.join(bin_name);
        verify_elf_file(&backup_path)?;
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

/// Atomically installs executable `src` into `dst` via a sibling temp file, `fsync`, `rename`, and
/// parent directory `fsync`.
pub fn atomic_install_binary(src: &Path, dst: &Path) -> Result<(), StateError> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("hopak-bin");
    let tmp = parent.join(format!(".{file_name}.hopak-update.{}", std::process::id()));
    copy_file_synced(src, &tmp, 0o755)?;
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

/// Atomically writes `bytes` to `path` with Unix permissions `mode`.
pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StateError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|source| StateError::Io {
            op: "creating",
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
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|source| StateError::Io {
        op: "chmod",
        path: tmp.clone(),
        source,
    })?;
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

fn copy_file_synced(src: &Path, dst: &Path, mode: u32) -> Result<(), StateError> {
    let mut input = File::open(src).map_err(|source| StateError::Io {
        op: "opening",
        path: src.to_owned(),
        source,
    })?;
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(dst)
        .map_err(|source| StateError::Io {
            op: "creating",
            path: dst.to_owned(),
            source,
        })?;
    std::io::copy(&mut input, &mut output).map_err(|source| StateError::Io {
        op: "copying",
        path: dst.to_owned(),
        source,
    })?;
    output.sync_all().map_err(|source| StateError::Io {
        op: "syncing",
        path: dst.to_owned(),
        source,
    })?;
    drop(output);
    fs::set_permissions(dst, fs::Permissions::from_mode(mode)).map_err(|source| StateError::Io {
        op: "chmod",
        path: dst.to_owned(),
        source,
    })?;
    Ok(())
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
    fn atomic_state_roundtrip_and_rollback_restore() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_path = CachedUpdateState::path_in(tmp.path());
        let state = CachedUpdateState {
            schema: CachedUpdateState::SCHEMA,
            repository: "digitwolf/hopak".to_owned(),
            current_version: "0.1.0".to_owned(),
            latest_version: Some("0.2.0".to_owned()),
            latest_tag: Some("v0.2.0".to_owned()),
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

        // Capture rollback of fake ELF binaries, overwrite them, then restore.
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

        for name in MANAGED_BINARIES {
            fs::write(bin_dir.join(name), new_bytes).expect("write new bin");
        }
        let restored = restore_rollback_snapshot(tmp.path()).expect("restore rollback");
        assert_eq!(restored.previous_version, "0.1.0");
        for name in MANAGED_BINARIES {
            assert_eq!(fs::read(bin_dir.join(name)).expect("read restored"), orig_bytes);
        }
    }
}
