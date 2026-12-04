//! `hopak admin backup create | restore` (DESIGN.md section 15.2): creates and restores passphrase-sealed
//! backup archives of `/var/lib/hopak-admin`, `/var/lib/hopak`, and `/var/lib/hopak-coord`.
//!
//! Every archive is encrypted and authenticated with `hopak_trust::seal` (Argon2id + XChaCha20-Poly1305)
//! under a passphrase chosen for the backup, written atomically with mode `0600`, and validated completely
//! in memory before `restore` writes a single file (also atomically with mode `0600`). `authority.pub` is
//! intentionally excluded per DESIGN.md section 15.2; the first command that unseals `authority.key` writes
//! it again.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use hopak_proto::Roster;
use hopak_trust::seal::{self, HEADER_LEN, NONCE_LEN, SALT_LEN, TAG_LEN};
use hopak_trust::{Passphrase, SealParams, Signed};
use hopakd::random;
use hopakd::text::hex;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::args::{BackupCreateArgs, BackupRestoreArgs, Paths};
use crate::authority::{AdminDir, PassphraseSource};
use crate::roster::WRITER;
use crate::runner::Clock;
use crate::untrusted::printable;

/// Magic prefix and format version (1) of the unsealed backup payload.
const MAGIC: &[u8; 8] = b"hpkbkup\x01";
/// Maximum total plaintext archive size in bytes (64 MiB): bounds memory on read and restore.
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of files in one backup archive.
const MAX_ENTRIES: usize = 10_000;
/// Maximum metadata JSON size in bytes.
const MAX_META_BYTES: usize = 16 * 1024;
/// Maximum length of an entry's relative path in bytes.
const MAX_REL_PATH_BYTES: usize = 256;
/// Timeout for `sqlite3 VACUUM INTO` when snapshotting `coord.db`.
const VACUUM_TIMEOUT: Duration = Duration::from_secs(15);
/// Strict file mode for the archive and every restored file.
const FILE_MODE: u32 = 0o600;
/// Strict directory mode for restored state directories.
const DIR_MODE: u32 = 0o700;

/// Passphrase prompt when creating a backup.
const CREATE_PROMPT: &str = "passphrase for the backup archive: ";
/// Passphrase prompt when opening a backup.
const RESTORE_PROMPT: &str = "passphrase of the backup archive: ";

/// Files collected from `agent_dir` (`/var/lib/hopak`) when present (DESIGN.md section 15.2).
const AGENT_FILES: &[&str] = &[
    "identity.key",
    "mesh.key",
    "gateway.key",
    "anchor",
    "join",
    "cache.bin",
    "cache.bin.prev",
    "agent.toml",
    "tunnel.toml",
];

/// Files collected from `admin_dir` (`/var/lib/hopak-admin`): `authority.key` is required; `authority.pub`
/// is excluded per DESIGN.md section 15.2.
const ADMIN_OPTIONAL_FILES: &[&str] = &["last-signed", "last-signed.roster"];

/// Which state directory an archive entry belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Section {
    /// `/var/lib/hopak-admin`
    Admin = 1,
    /// `/var/lib/hopak`
    Agent = 2,
    /// `/var/lib/hopak-coord`
    Coord = 3,
}

impl Section {
    fn from_byte(byte: u8) -> anyhow::Result<Self> {
        match byte {
            1 => Ok(Self::Admin),
            2 => Ok(Self::Agent),
            3 => Ok(Self::Coord),
            other => bail!("unknown backup section byte {other}"),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Agent => "agent",
            Self::Coord => "coord",
        }
    }
}

/// One file inside a backup archive; its content wipes itself on drop.
struct Entry {
    section: Section,
    rel_path: String,
    content: Zeroizing<Vec<u8>>,
}

/// Metadata stored in the backup archive header.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BackupMeta {
    created_at: u64,
    writer: String,
    roster_serial: Option<u64>,
    roster_issued_at: Option<u64>,
    roster_hash: Option<String>,
}

impl BackupMeta {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "created_at": self.created_at,
            "writer": self.writer,
            "roster_serial": self.roster_serial,
            "roster_issued_at": self.roster_issued_at,
            "roster_hash": self.roster_hash,
        })
    }

    fn from_json(value: &serde_json::Value) -> anyhow::Result<Self> {
        let Some(obj) = value.as_object() else {
            bail!("backup metadata is not a JSON object");
        };
        let created_at = obj
            .get("created_at")
            .and_then(serde_json::Value::as_u64)
            .context("backup metadata lacks created_at")?;
        let writer = obj
            .get("writer")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let roster_serial = obj.get("roster_serial").and_then(serde_json::Value::as_u64);
        let roster_issued_at = obj.get("roster_issued_at").and_then(serde_json::Value::as_u64);
        let roster_hash = obj
            .get("roster_hash")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Ok(Self {
            created_at,
            writer,
            roster_serial,
            roster_issued_at,
            roster_hash,
        })
    }
}

/// Validates a relative path stored in a backup entry to prevent path traversal or unsafe names.
fn validate_rel_path(rel_path: &str) -> anyhow::Result<()> {
    if rel_path.is_empty() || rel_path.len() > MAX_REL_PATH_BYTES {
        bail!("invalid backup entry path length: {}", rel_path.len());
    }
    if rel_path.contains('\0') || rel_path.contains('\\') || rel_path.starts_with('/') {
        bail!("unsafe backup entry path: {:?}", printable(rel_path));
    }
    let path = Path::new(rel_path);
    let mut components = 0_usize;
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let text = part
                    .to_str()
                    .with_context(|| format!("non-UTF-8 component in {:?}", printable(rel_path)))?;
                if text.is_empty()
                    || !text
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    bail!("disallowed character in backup path {:?}", printable(rel_path));
                }
                components = components.saturating_add(1);
            }
            _ => bail!("unsafe component in backup entry path {:?}", printable(rel_path)),
        }
    }
    if components == 0 || components > 2 {
        bail!("unexpected path depth in backup entry {:?}", printable(rel_path));
    }
    Ok(())
}

/// Reads a regular file into a wiping buffer, enforcing a maximum remaining budget.
fn read_bounded_secret(path: &Path, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta = fs::metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!("{} exceeds the backup size limit", path.display());
    }
    Ok(bytes)
}

/// Encodes `meta` and `entries` into a single plaintext buffer that wipes itself on drop.
fn encode_archive(meta: &BackupMeta, entries: &[Entry]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta_bytes = serde_json::to_vec(&meta.to_json()).context("encoding backup metadata")?;
    let meta_len = u32::try_from(meta_bytes.len()).context("backup metadata too large")?;
    let count = u32::try_from(entries.len()).context("too many backup entries")?;
    let mut buf = Zeroizing::new(Vec::new());
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&meta_len.to_be_bytes());
    buf.extend_from_slice(&meta_bytes);
    buf.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        validate_rel_path(&entry.rel_path)?;
        let path_bytes = entry.rel_path.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).context("backup path too long")?;
        let content_len = u32::try_from(entry.content.len()).context("backup entry too large")?;
        buf.push(entry.section as u8);
        buf.extend_from_slice(&path_len.to_be_bytes());
        buf.extend_from_slice(path_bytes);
        buf.extend_from_slice(&content_len.to_be_bytes());
        buf.extend_from_slice(&entry.content);
        if buf.len() > MAX_ARCHIVE_BYTES {
            bail!("backup archive exceeds the {MAX_ARCHIVE_BYTES} byte limit");
        }
    }
    Ok(buf)
}

/// Cursor for bounds-checked decoding of an unsealed backup payload.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize, what: &str) -> anyhow::Result<&'a [u8]> {
        let Some((head, tail)) = self.rest.split_at_checked(len) else {
            bail!("backup archive truncated while reading {what}");
        };
        self.rest = tail;
        Ok(head)
    }

    fn take_u8(&mut self, what: &str) -> anyhow::Result<u8> {
        let [byte] = *self.take(1, what)?.first_chunk::<1>().context("truncated u8")?;
        Ok(byte)
    }

    fn take_u16(&mut self, what: &str) -> anyhow::Result<u16> {
        let bytes = *self.take(2, what)?.first_chunk::<2>().context("truncated u16")?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn take_u32(&mut self, what: &str) -> anyhow::Result<u32> {
        let bytes = *self.take(4, what)?.first_chunk::<4>().context("truncated u32")?;
        Ok(u32::from_be_bytes(bytes))
    }
}

/// Parses and validates an unsealed backup archive in memory.
fn decode_archive(bytes: &[u8]) -> anyhow::Result<(BackupMeta, Vec<Entry>)> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        bail!("backup payload exceeds {MAX_ARCHIVE_BYTES} bytes");
    }
    let mut reader = Reader { rest: bytes };
    let magic = reader.take(MAGIC.len(), "magic header")?;
    if magic != MAGIC {
        bail!("unrecognized backup archive format or unsupported version");
    }
    let meta_len = usize::try_from(reader.take_u32("metadata length")?).unwrap_or(usize::MAX);
    if meta_len > MAX_META_BYTES {
        bail!("backup metadata exceeds {MAX_META_BYTES} bytes");
    }
    let meta_bytes = reader.take(meta_len, "metadata")?;
    let meta_json: serde_json::Value =
        serde_json::from_slice(meta_bytes).context("parsing backup metadata JSON")?;
    let meta = BackupMeta::from_json(&meta_json)?;

    let count = usize::try_from(reader.take_u32("entry count")?).unwrap_or(usize::MAX);
    if count > MAX_ENTRIES {
        bail!("backup archive holds {count} entries, above limit {MAX_ENTRIES}");
    }
    let mut seen: BTreeSet<(Section, String)> = BTreeSet::new();
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let section = Section::from_byte(reader.take_u8("entry section")?)?;
        let path_len = usize::from(reader.take_u16("entry path length")?);
        if path_len > MAX_REL_PATH_BYTES {
            bail!("backup entry path exceeds {MAX_REL_PATH_BYTES} bytes");
        }
        let path_bytes = reader.take(path_len, "entry path")?;
        let rel_path = std::str::from_utf8(path_bytes)
            .context("backup entry path is not valid UTF-8")?
            .to_owned();
        validate_rel_path(&rel_path)?;
        if !seen.insert((section, rel_path.clone())) {
            bail!("duplicate entry {}/{rel_path} in backup archive", section.label());
        }
        let content_len = usize::try_from(reader.take_u32("entry content length")?).unwrap_or(usize::MAX);
        let content = reader.take(content_len, "entry content")?;
        entries.push(Entry {
            section,
            rel_path,
            content: Zeroizing::new(content.to_vec()),
        });
    }
    if !reader.rest.is_empty() {
        bail!(
            "backup archive has {} unexpected trailing byte(s)",
            reader.rest.len()
        );
    }
    Ok((meta, entries))
}

/// Private `0700` staging directory that removes itself and its contents on drop.
struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create() -> anyhow::Result<Self> {
        let mut suffix = [0_u8; 8];
        random(&mut suffix, "a temporary backup directory name")?;
        let path = std::env::temp_dir().join(format!("hopak-backup-stage-{}", hex(&suffix)));
        fs::DirBuilder::new()
            .mode(DIR_MODE)
            .create(&path)
            .with_context(|| format!("creating private staging directory {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(DIR_MODE))
            .with_context(|| format!("setting mode 0700 on {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.path);
    }
}

/// Formats a SQLite single-quoted string literal by doubling any embedded `'`.
fn escape_sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

/// Removes stale SQLite WAL/SHM sidecars next to a restored database file so SQLite cannot replay old WAL
/// frames onto the freshly restored database.
fn remove_sqlite_sidecars(db_path: &Path) -> anyhow::Result<()> {
    let Some(file_name) = db_path.file_name() else {
        return Ok(());
    };
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_name = file_name.to_os_string();
        sidecar_name.push(suffix);
        let sidecar = db_path.with_file_name(sidecar_name);
        match fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("removing stale SQLite sidecar {}", sidecar.display()));
            }
        }
    }
    Ok(())
}

/// Snapshots `coord.db` using `sqlite3 ... "VACUUM INTO ..."` inside a private `0700` staging directory
/// when `sqlite3` is available, falling back to a direct read if `sqlite3` is absent (warning when a
/// non-empty WAL exists).
async fn read_coord_db(
    coord_dir: &Path,
    max_bytes: usize,
    out: &mut impl Write,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let db_path = coord_dir.join("coord.db");
    if !db_path.is_file() {
        return Ok(None);
    }
    let stage = StagingDir::create()?;
    let snap_path = stage.path().join("coord.db");
    if let Some(snap_str) = snap_path.to_str() {
        let sql = format!("VACUUM INTO '{}';", escape_sql_literal(snap_str));
        let vacuum = Command::new("sqlite3")
            .arg(&db_path)
            .arg(&sql)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(VACUUM_TIMEOUT, vacuum).await {
            Ok(Ok(output)) if output.status.success() && snap_path.is_file() => {
                return read_bounded_secret(&snap_path, max_bytes).map(Some);
            }
            Ok(Ok(_) | Err(_)) | Err(_) => {}
        }
    }
    let wal = coord_dir.join("coord.db-wal");
    if wal.is_file() && fs::metadata(&wal).map(|meta| meta.len()).unwrap_or(0) > 0 {
        writeln!(
            out,
            "warning: sqlite3 VACUUM INTO unavailable while {} is non-empty; copying coord.db directly \
             may miss uncheckpointed WAL transactions (DESIGN.md section 15.2)",
            wal.display()
        )?;
    }
    read_bounded_secret(&db_path, max_bytes).map(Some)
}

/// Extracts roster serial, hash, and verified `issued_at` from `admin_dir` and `agent_dir`.
///
/// `last-signed.roster` is only decoded after its signature verifies under `authority.pub` and the mesh id
/// recorded in `agent_dir/anchor` (DESIGN.md section 12.2: verify before decode).
fn read_roster_meta(admin: &AdminDir, agent_dir: &Path) -> (Option<u64>, Option<u64>, Option<String>) {
    let last = admin.last_signed().ok().flatten();
    let serial = last.map(|(serial, _)| serial.get());
    let hash = last.map(|(_, hash)| hex(hash.as_bytes()));
    let mesh_id = read_anchor_mesh_id(&agent_dir.join("anchor"));
    let issued_at = (|| {
        let mesh = mesh_id?;
        let pub_key = admin.public_key().ok().flatten()?;
        let wire_signed = admin.signed_roster().ok().flatten()?;
        let signed = Signed::<Roster>::from_wire(wire_signed).ok()?;
        let verified = signed.verify(mesh, pub_key).ok()?;
        Some(verified.object().issued_at().as_secs())
    })();
    (serial, issued_at, hash)
}

/// Reads the `mesh <64 hex>` line from `/var/lib/hopak/anchor`, if present.
fn read_anchor_mesh_id(path: &Path) -> Option<hopak_proto::MeshId> {
    let text = fs::read_to_string(path).ok()?;
    let hex_mesh = text.lines().find_map(|line| line.strip_prefix("mesh "))?.trim();
    let bytes = hopakd::text::parse_hex(hex_mesh)?;
    hopak_proto::MeshId::try_from(bytes.as_slice()).ok()
}

/// Writes `bytes` to `path` atomically with strict mode `0600` and syncs both file and parent directory.
fn write_atomic_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp_path = path.with_file_name(tmp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(&tmp_path)
        .with_context(|| format!("writing {}", tmp_path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .with_context(|| format!("setting permissions on {}", tmp_path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", tmp_path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).with_context(|| format!("renaming to {}", path.display()))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing {}", parent.display()))
}

/// Seals `plaintext` under `passphrase` using Argon2id + XChaCha20-Poly1305.
fn seal_archive(passphrase: &Passphrase, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    random(&mut salt, "a backup salt")?;
    random(&mut nonce, "a backup nonce")?;
    seal::seal(passphrase, plaintext, SealParams::RFC9106_SECOND, salt, nonce)
        .context("sealing the backup archive")
}

/// `hopak admin backup create` (DESIGN.md section 15.2).
pub async fn create(
    paths: &Paths,
    args: &BackupCreateArgs,
    clock: &Clock,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let admin = AdminDir::new(&paths.admin_dir);
    if !admin.has_key() {
        bail!(
            "no authority key at {}: nothing to back up (run hopak admin init first)",
            admin.key_path().display()
        );
    }

    let passphrase = PassphraseSource::from_option(args.passphrase_file.clone()).read(CREATE_PROMPT, true)?;

    let mut entries: Vec<Entry> = Vec::new();
    let mut budget = MAX_ARCHIVE_BYTES;
    let mut push_file = |section: Section, rel_path: &str, full_path: &Path| -> anyhow::Result<()> {
        let content = read_bounded_secret(full_path, budget)?;
        budget = budget.saturating_sub(content.len());
        entries.push(Entry {
            section,
            rel_path: rel_path.to_owned(),
            content,
        });
        Ok(())
    };

    // 1. Admin directory: authority.key + last-signed + last-signed.roster (never authority.pub).
    push_file(Section::Admin, "authority.key", &admin.key_path())?;
    for name in ADMIN_OPTIONAL_FILES {
        let path = paths.admin_dir.join(name);
        if path.is_file() {
            push_file(Section::Admin, name, &path)?;
        }
    }

    // 2. Agent state directory (if present): identity/mesh/gateway keys, anchor/join, cache, config, PSKs.
    if args.agent_dir.is_dir() {
        for name in AGENT_FILES {
            let path = args.agent_dir.join(name);
            if path.is_file() {
                push_file(Section::Agent, name, &path)?;
            }
        }
        let spokes_dir = args.agent_dir.join("spokes");
        if spokes_dir.is_dir() {
            let mut psk_files: Vec<String> = fs::read_dir(&spokes_dir)
                .with_context(|| format!("reading {}", spokes_dir.display()))?
                .filter_map(Result::ok)
                .filter(|entry| entry.path().is_file())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| {
                    Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("psk"))
                })
                .collect();
            psk_files.sort_unstable();
            for name in psk_files {
                let rel = format!("spokes/{name}");
                push_file(Section::Agent, &rel, &spokes_dir.join(&name))?;
            }
        }
    }

    // 3. Coordinator state directory (if present): coord.db via VACUUM INTO.
    if args.coord_dir.is_dir()
        && let Some(db_bytes) = read_coord_db(&args.coord_dir, budget, out).await?
    {
        entries.push(Entry {
            section: Section::Coord,
            rel_path: "coord.db".to_owned(),
            content: db_bytes,
        });
    }

    entries.sort_by(|a, b| (a.section, &a.rel_path).cmp(&(b.section, &b.rel_path)));
    let (roster_serial, roster_issued_at, roster_hash) = read_roster_meta(&admin, &args.agent_dir);
    let meta = BackupMeta {
        created_at: clock.now().as_secs(),
        writer: WRITER.to_owned(),
        roster_serial,
        roster_issued_at,
        roster_hash,
    };

    let plaintext = encode_archive(&meta, &entries)?;
    let sealed = seal_archive(&passphrase, &plaintext)?;
    write_atomic_0600(&args.out, &sealed)?;

    let admin_count = entries.iter().filter(|e| e.section == Section::Admin).count();
    let agent_count = entries.iter().filter(|e| e.section == Section::Agent).count();
    let coord_count = entries.iter().filter(|e| e.section == Section::Coord).count();
    writeln!(
        out,
        "backup: wrote {} ({} bytes, mode 0600): {admin_count} admin, {agent_count} agent, {coord_count} \
         coord file(s)",
        args.out.display(),
        sealed.len()
    )?;
    if let Some(serial) = meta.roster_serial {
        writeln!(out, "backup: roster serial {serial}")?;
    }
    Ok(())
}

/// Maps an archive entry to its destination path on disk.
fn entry_destination(paths: &Paths, args: &BackupRestoreArgs, entry: &Entry) -> PathBuf {
    let base = match entry.section {
        Section::Admin => &paths.admin_dir,
        Section::Agent => &args.agent_dir,
        Section::Coord => &args.coord_dir,
    };
    base.join(&entry.rel_path)
}

/// `hopak admin backup restore` (DESIGN.md section 15.2).
pub fn restore(paths: &Paths, args: &BackupRestoreArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let max_sealed = MAX_ARCHIVE_BYTES
        .saturating_add(HEADER_LEN)
        .saturating_add(TAG_LEN);
    let sealed = read_bounded_secret(&args.file, max_sealed)?;
    let passphrase =
        PassphraseSource::from_option(args.passphrase_file.clone()).read(RESTORE_PROMPT, false)?;
    let opened = seal::open(&passphrase, &sealed)
        .with_context(|| format!("opening backup archive {}", args.file.display()))?;
    let (meta, entries) = decode_archive(opened.expose_bytes())
        .with_context(|| format!("validating backup archive {}", args.file.display()))?;

    let admin_count = entries.iter().filter(|e| e.section == Section::Admin).count();
    let agent_count = entries.iter().filter(|e| e.section == Section::Agent).count();
    let coord_count = entries.iter().filter(|e| e.section == Section::Coord).count();

    if args.verify_only {
        writeln!(
            out,
            "backup: verified {} ({admin_count} admin, {agent_count} agent, {coord_count} coord file(s), \
             created_at {})",
            args.file.display(),
            meta.created_at
        )?;
        if let Some(serial) = meta.roster_serial {
            writeln!(out, "backup: roster serial {serial}")?;
        }
        return Ok(());
    }

    if !args.force {
        let existing: Vec<String> = entries
            .iter()
            .map(|entry| entry_destination(paths, args, entry))
            .filter(|dest| dest.exists())
            .map(|dest| dest.display().to_string())
            .collect();
        if !existing.is_empty() {
            bail!(
                "refusing to overwrite existing file(s) without --force: {}",
                existing.join(", ")
            );
        }
    }

    for entry in &entries {
        let dest = entry_destination(paths, args, entry);
        if entry.section == Section::Coord && entry.rel_path == "coord.db" {
            remove_sqlite_sidecars(&dest)?;
        }
        write_atomic_0600(&dest, &entry.content)?;
    }

    writeln!(
        out,
        "backup: restored {admin_count} admin, {agent_count} agent, {coord_count} coord file(s) with mode \
         0600"
    )?;
    match (meta.roster_serial, meta.roster_issued_at) {
        (Some(serial), Some(issued_at)) => {
            writeln!(
                out,
                "backup: restored roster serial {serial} (issued_at {issued_at})"
            )?;
        }
        (Some(serial), None) => {
            writeln!(out, "backup: restored roster serial {serial}")?;
        }
        (None, _) => {}
    }
    writeln!(
        out,
        "\nWarning (DESIGN.md section 15.2): a backup may be older than the last change. Later changes, \
         revocations included, exist only on other nodes until the coordinator and hub agent catch up from \
         the first member that connects; until then `hopak admin` wants `--force`."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_round_trip_and_path_traversal_rejection() {
        let meta = BackupMeta {
            created_at: 1_800_000_000,
            writer: "hopak 0.1.0".to_owned(),
            roster_serial: Some(7),
            roster_issued_at: Some(1_799_999_000),
            roster_hash: Some("AA".repeat(32)),
        };
        let entries = vec![
            Entry {
                section: Section::Admin,
                rel_path: "authority.key".to_owned(),
                content: Zeroizing::new(b"sealed-key".to_vec()),
            },
            Entry {
                section: Section::Agent,
                rel_path: "spokes/2.psk".to_owned(),
                content: Zeroizing::new(vec![0x5A; 32]),
            },
        ];
        let encoded = encode_archive(&meta, &entries).unwrap();
        let (decoded_meta, decoded_entries) = decode_archive(&encoded).unwrap();
        assert_eq!(decoded_meta, meta);
        assert_eq!(decoded_entries.len(), 2);
        assert_eq!(decoded_entries[0].rel_path, "authority.key");
        assert_eq!(decoded_entries[1].rel_path, "spokes/2.psk");
        assert_eq!(decoded_entries[1].content.as_slice(), &[0x5A; 32]);

        for bad in [
            "",
            "/etc/passwd",
            "../authority.key",
            "spokes/../identity.key",
            "a/b/c",
            "bad\\path",
            "bad\0name",
            "bad name",
        ] {
            assert!(validate_rel_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sql_literal_escaping_and_staging_dir_cleanup() {
        assert_eq!(escape_sql_literal("/tmp/plain.db"), "/tmp/plain.db");
        assert_eq!(
            escape_sql_literal("/tmp/o'brien's/coord.db"),
            "/tmp/o''brien''s/coord.db"
        );

        let stage_path = {
            let stage = StagingDir::create().unwrap();
            let mode = fs::metadata(stage.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            let file = stage.path().join("coord.db");
            fs::write(&file, b"snap").unwrap();
            stage.path().to_path_buf()
        };
        assert!(!stage_path.exists(), "staging dir must be removed on drop");
    }
}
