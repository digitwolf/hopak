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
/// section 9.2, decision-log row 138): `/var/lib/wgmesh/uplink-forwarding`. The host adapter reads and writes
/// it ([`wgmesh_host::UplinkRecord`]), crash-consistent as the files here are.
pub(crate) const UPLINK_RECORD: &str = "uplink-forwarding";

/// `<name>.tmp` beside `path`.
pub(crate) fn temporary(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Writes `bytes` to `path` so that a crash leaves the old content or the new, never a part: a temporary
/// file with mode 0600, synced, renamed over `path`, then the directory synced.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = temporary(path);
    write_synced(&temporary, bytes)?;
    fs::rename(&temporary, path)?;
    sync_dir(path)
}

/// Writes and syncs a new file with mode 0600, replacing one of that name.
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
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
    File::open(dir)?.sync_all()
}

/// Creates a directory with mode 0700 if it is absent.
pub(crate) fn ensure_dir(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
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

/// Reads a file of at most `max` bytes into a buffer that wipes itself, or `None` if it does not exist.
pub(crate) fn read_bounded(path: &Path, max: usize) -> io::Result<Option<Bounded>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let len = file.metadata()?.len();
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
}
