//! Atomic `0600` secret file writer resistant to symlink following, umask widening, and predictable
//! temp-file races (CORE-11).

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use anyhow::{Context, bail};
use hopakd::text::hex;
use rustix::fs::OFlags;

/// Strict file mode applied via `fchmod` to every secret file.
pub const SECRET_FILE_MODE: u32 = 0o600;
/// Strict directory mode used when creating missing parent directories for secret files.
pub const SECRET_DIR_MODE: u32 = 0o700;

/// Atomically writes `bytes` to `path` with strict `0600` permissions using a CSPRNG temporary file
/// opened with `O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmod(0o600)`, `sync_all`, `rename`, and parent
/// directory sync.
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    write_atomic_0600_owned(path, bytes, None)
}

/// Like [`write_atomic_0600`], additionally setting `uid:gid` ownership via `fchown` before rename
/// when `owner` is `Some((uid, gid))` (tolerating `PermissionDenied` when running unprivileged).
pub fn write_atomic_0600_owned(path: &Path, bytes: &[u8], owner: Option<(u32, u32)>) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to write secret file over symlink {}", path.display());
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        DirBuilder::new()
            .recursive(true)
            .mode(SECRET_DIR_MODE)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).context("drawing OS randomness for secret temp file")?;
    let base_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("secret");
    let tmp_path = parent.join(format!(".{base_name}.tmp-{}", hex(&nonce)));

    let open_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SECRET_FILE_MODE)
        .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
        .open(&tmp_path)
        .with_context(|| format!("creating secret temp file {}", tmp_path.display()));
    let mut file = open_res?;

    let write_res = (|| -> anyhow::Result<()> {
        file.set_permissions(Permissions::from_mode(SECRET_FILE_MODE))
            .with_context(|| format!("setting mode 0600 on {}", tmp_path.display()))?;
        if let Some((uid, gid)) = owner {
            match std::os::unix::fs::fchown(&file, Some(uid), Some(gid)) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("setting ownership {uid}:{gid} on {}", tmp_path.display()));
                }
            }
        }
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(file);
        let _removed = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _removed = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("renaming secret file into {}", path.display()));
    }
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing {}", parent.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_0600_tightens_existing_0644_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret.key");

        // Pre-create a world-readable file; atomic replacement must enforce 0600.
        fs::write(&target, b"old-wide").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();

        write_atomic_0600(&target, b"fresh-secret").unwrap();
        let meta = fs::symlink_metadata(&target).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"fresh-secret");

        // Pre-existing symlink must be refused and its target left untouched.
        let decoy = dir.path().join("decoy.txt");
        fs::write(&decoy, b"untouched").unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&decoy, &link).unwrap();

        let _err = write_atomic_0600(&link, b"should-not-write").unwrap_err();
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched");
    }
}
