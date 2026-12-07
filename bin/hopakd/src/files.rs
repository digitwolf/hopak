//! Crash-consistent files: written under a temporary name, synced, renamed into place, and the directory
//! synced (DESIGN.md section 4.4). Every function here blocks; the agent runs them on `spawn_blocking`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// The mode of every file the agent writes: its keys, its anchor, its cache and the spoke keys are root's
/// alone (DESIGN.md section 3.1).
pub const FILE_MODE: u32 = 0o600;
/// The mode of the directories the agent creates.
pub const DIR_MODE: u32 = 0o700;
/// The record of the uplink flags the agent owns for an internet exit, in the state directory (DESIGN.md
/// section 9.2, decision-log row 138): `/var/lib/hopak/uplink-forwarding`. The host adapter reads and writes
/// it ([`hopak_host::UplinkRecord`]), crash-consistent as the files here are.
pub(crate) const UPLINK_RECORD: &str = "uplink-forwarding";

/// Linux `O_NOFOLLOW` flag matching `include/uapi/asm-generic/fcntl.h` and per-arch overrides
/// (`arm`/`aarch64`/`powerpc`/`m68k` use `0x8000`; `x86_64`/`x86`/`riscv`/`mips`/`s390x` use `0x20000`).
#[cfg(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "m68k"
))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(not(any(
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "m68k"
)))]
const O_NOFOLLOW: i32 = 0x20000;

/// `<name>.tmp` beside `path`.
pub(crate) fn temporary(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

/// `<name>.tmp.<16-hex>` beside `path` using 64 bits of OS CSPRNG (`CORE-11`).
fn temporary_random(path: &Path) -> io::Result<PathBuf> {
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|err| io::Error::other(format!("CSPRNG failed for temp filename: {err}")))?;
    let mut suffix = String::with_capacity(21);
    suffix.push_str(".tmp.");
    for byte in nonce {
        let _ignored = std::fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

/// Writes `bytes` to `path` so that a crash leaves the old content or the new, never a part: a fresh
/// CSPRNG-named temporary file created with `O_NOFOLLOW` + `create_new` + mode `0600`, synced, renamed
/// over `path`, then the directory synced (`CORE-11`).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = temporary_random(path)?;
    if let Err(err) = write_synced_new(&temporary, bytes) {
        let _ignored = fs::remove_file(&temporary);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temporary, path) {
        let _ignored = fs::remove_file(&temporary);
        return Err(err);
    }
    sync_dir(path)
}

/// Creates a brand-new file at `path` with `O_NOFOLLOW`, `create_new(true)`, and mode `0600`, writes
/// `bytes`, and syncs it to disk.
fn write_synced_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Writes and syncs a file with mode `0600` and `O_NOFOLLOW`, refusing symlinks (`CORE-11`).
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    // A file that existed keeps its mode through `open`; set it again.
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Syncs the directory that holds `path`, so that a rename in it survives a crash.
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(dir)?
        .sync_all()
}

/// Creates a directory with mode `0700` if it is absent; if it already exists, verifies via
/// `symlink_metadata` that it is a real directory (never a symlink) (`CORE-11`).
pub(crate) fn ensure_dir(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory path is not a real directory",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// What reading a bounded file found.
pub(crate) enum Bounded {
    /// The file's content.
    Read(Zeroizing<Vec<u8>>),
    /// The file is longer than the bound; this is its length.
    TooLong(u64),
}

/// Content and modification time of a non-symlink regular file read under a hard byte cap.
pub(crate) struct RegularFileRead {
    /// Raw file bytes (guaranteed `<= max`).
    pub(crate) bytes: Vec<u8>,
    /// File modification timestamp from the open file descriptor's metadata.
    pub(crate) modified: Option<std::time::SystemTime>,
}

/// Opens `path` with `O_NOFOLLOW`, verifies it is a regular file (never a symlink, FIFO, or directory),
/// enforces `max` bytes both before and during reading, and returns its bytes and `mtime`.
///
/// Returns `Ok(None)` if `path` does not exist.
pub(crate) fn read_bounded_regular(path: &Path, max: u64) -> io::Result<Option<RegularFileRead>> {
    let file = match OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    let declared = meta.len();
    if declared > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file size {declared} exceeds limit {max}"),
        ));
    }
    let cap = usize::try_from(declared).unwrap_or(0).min(1024 * 1024);
    let mut bytes = Vec::with_capacity(cap);
    let limit = max.saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file grew past limit {max} while reading"),
        ));
    }
    Ok(Some(RegularFileRead {
        bytes,
        modified: meta.modified().ok(),
    }))
}

/// Reads a secret file of at most `max` bytes into a `Zeroizing<Vec<u8>>`, opening with `O_NOFOLLOW`
/// and verifying it is a regular file so symlinks/FIFOs cannot redirect or block key loads (`CORE-11`).
pub(crate) fn read_bounded_secret(path: &Path, max: usize) -> io::Result<Option<Bounded>> {
    let file = match OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret path is not a regular file",
        ));
    }
    read_bounded_from_file(file, meta.len(), max)
}

/// Overwrites a regular secret file at `path` (opened with `O_NOFOLLOW` so symlinks are never
/// followed) with `wipe_len` zero bytes, syncs the zeroed data, unlinks `path`, and syncs its
/// parent directory. Returns `Ok(())` when `path` does not exist.
pub(crate) fn wipe_and_remove_secret(path: &Path, wipe_len: usize) -> io::Result<()> {
    let mut file = match OpenOptions::new().write(true).custom_flags(O_NOFOLLOW).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret path is not a regular file",
        ));
    }
    let zeros = vec![0_u8; wipe_len];
    file.write_all(&zeros)?;
    file.sync_all()?;
    drop(file);
    match fs::remove_file(path) {
        Ok(()) => sync_dir(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Reads a file of at most `max` bytes into a buffer that wipes itself, or `None` if it does not exist.
pub(crate) fn read_bounded(path: &Path, max: usize) -> io::Result<Option<Bounded>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let len = file.metadata()?.len();
    read_bounded_from_file(file, len, max)
}

fn read_bounded_from_file(file: File, len: u64, max: usize) -> io::Result<Option<Bounded>> {
    if usize::try_from(len).map_or(true, |len| len > max) {
        return Ok(Some(Bounded::TooLong(len)));
    }
    let mut content = Zeroizing::new(Vec::with_capacity(usize::try_from(len).unwrap_or(max)));
    // One byte past the bound tells a file that grew since `metadata` from one that did not.
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit).read_to_end(&mut content)?;
    if content.len() > max {
        let grown = u64::try_from(content.len()).unwrap_or(u64::MAX);
        return Ok(Some(Bounded::TooLong(grown)));
    }
    Ok(Some(Bounded::Read(content)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_atomic_write_replaces_the_file_with_mode_0600_and_leaves_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.bin");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, FILE_MODE);
        assert!(!temporary(&path).exists());
    }

    #[test]
    fn a_bounded_read_refuses_a_file_over_the_bound_and_reports_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(read_bounded(&path, 4).unwrap().is_none());
        fs::write(&path, b"12345").unwrap();
        assert!(matches!(
            read_bounded(&path, 4).unwrap(),
            Some(Bounded::TooLong(5))
        ));
        let Some(Bounded::Read(content)) = read_bounded(&path, 5).unwrap() else {
            panic!("five bytes fit a bound of five");
        };
        assert_eq!(content.as_slice(), b"12345");
    }

    #[test]
    fn secret_reads_writes_and_ensure_dir_refuse_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_file = dir.path().join("real.key");
        fs::write(&real_file, b"secret").unwrap();
        let link_file = dir.path().join("link.key");
        symlink(&real_file, &link_file).unwrap();

        assert!(read_bounded_secret(&link_file, 32).is_err());
        assert!(write_synced(&link_file, b"overwrite").is_err());
        assert!(wipe_and_remove_secret(&link_file, 64).is_err());
        assert_eq!(fs::read(&real_file).unwrap(), b"secret");

        let Some(Bounded::Read(secret)) = read_bounded_secret(&real_file, 32).unwrap() else {
            panic!("regular secret file should read");
        };
        assert_eq!(secret.as_slice(), b"secret");

        let real_dir = dir.path().join("real_dir");
        ensure_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(ensure_dir(&link_dir).is_err());

        // `read_bounded_regular` rejects symlinks and oversized files, and returns mtime on regular files.
        assert!(read_bounded_regular(&link_file, 32).is_err());
        assert!(read_bounded_regular(&real_file, 3).is_err());
        let read = read_bounded_regular(&real_file, 32).unwrap().unwrap();
        assert_eq!(read.bytes, b"secret");
        assert!(read.modified.is_some());

        wipe_and_remove_secret(&real_file, 64).unwrap();
        assert!(!real_file.exists());
        wipe_and_remove_secret(&real_file, 64).unwrap();
    }
}
