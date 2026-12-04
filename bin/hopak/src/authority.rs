//! The authority key and what is kept beside it (DESIGN.md sections 3.1, 3.2 and 13.1):
//!
//! ```text
//! /var/lib/hopak-admin/       0700
//!   authority.key             0600  the Ed25519 authority key, sealed under a passphrase
//!   authority.pub             0600  its public key in its wire form, 33 bytes, not sealed
//!   last-signed               0600  the serial and the hash of the last roster this CLI signed
//!   last-signed.roster        0600  that roster, a `hopak.v1.Signed` exactly as signed
//! ```
//!
//! The copy of the roster is public data under the authority's signature; it is kept so that a roster the
//! local agent did not take can be handed to it again, byte for byte, instead of a second roster being
//! signed for its serial (DESIGN.md section 3.2, decision-log row 99). The public key is public data too:
//! `policy check` and `policy plan`, which sign nothing, verify the agent's roster under it and leave the key
//! sealed. `init` writes it, and every command that unseals the key writes it again when it is missing or
//! names another key (decision-log row 121).
//!
//! The key is loaded by `hopak admin` alone, never by a daemon (section 4.6). Its passphrase is read from
//! the terminal without echo, or from a file for tests; never from the argument list (section 3.4).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use hopak_proto::{RosterHash, Serial, SigPublicKey, wire};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN};
use hopak_trust::{AuthoritySecretKey, Passphrase, SealParams};
use hopakd::random;
use hopakd::text::{hex, parse_hex};
use prost::Message;
use zeroize::Zeroizing;

/// The longest passphrase read, in bytes.
const MAX_PASSPHRASE: usize = 1024;
/// The largest copy of a signed roster read: a control frame (DESIGN.md section 4.2).
const MAX_SIGNED_ROSTER: u64 = 256 * 1024;
/// The longest public key file read: longer than the 33 bytes of an Ed25519 key, so that a longer file is
/// refused rather than cut.
const MAX_PUBLIC_KEY: u64 = 64;

/// Where the passphrase comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassphraseSource {
    /// The controlling terminal, without echo.
    Terminal,
    /// The first line of a file. For tests only.
    File(PathBuf),
}

impl PassphraseSource {
    /// The file if one is named, else the terminal.
    pub fn from_option(file: Option<PathBuf>) -> Self {
        file.map(Self::File).unwrap_or(Self::Terminal)
    }

    /// Reads the passphrase. With `confirm`, the terminal asks twice and the two must match.
    pub fn read(&self, prompt: &str, confirm: bool) -> anyhow::Result<Passphrase> {
        let text = match self {
            Self::File(path) => {
                let content = Zeroizing::new(
                    fs::read(path)
                        .with_context(|| format!("reading the passphrase file {}", path.display()))?,
                );
                let line = content.split(|byte| *byte == b'\n').next().unwrap_or_default();
                Zeroizing::new(line.to_vec())
            }
            Self::Terminal => {
                let first = read_terminal(prompt, MAX_PASSPHRASE)?;
                if confirm {
                    let again = read_terminal("again: ", MAX_PASSPHRASE)?;
                    if first != again {
                        bail!("the two passphrases differ");
                    }
                }
                first
            }
        };
        if text.is_empty() {
            bail!("the passphrase is empty");
        }
        if text.len() > MAX_PASSPHRASE {
            bail!("the passphrase is longer than {MAX_PASSPHRASE} bytes");
        }
        Ok(Passphrase::from_bytes(text.to_vec()))
    }
}

/// Reads one line of at most `max` bytes from `/dev/tty` with echo off, and puts the terminal back as it
/// was. A longer line is cut one byte past `max`, which the caller refuses.
pub(crate) fn read_terminal(prompt: &str, max: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("no terminal to read a secret from; secrets are never taken from the command line")?;
    let before = rustix::termios::tcgetattr(&tty).context("reading the terminal's settings")?;
    let mut silent = before.clone();
    silent.local_modes.remove(rustix::termios::LocalModes::ECHO);
    rustix::termios::tcsetattr(&tty, rustix::termios::OptionalActions::Flush, &silent)
        .context("turning the terminal's echo off")?;
    let mut writer = &tty;
    let read = (|| -> anyhow::Result<Zeroizing<Vec<u8>>> {
        writer.write_all(prompt.as_bytes())?;
        writer.flush()?;
        Ok(read_line(&mut &tty, max)?)
    })();
    let restored = rustix::termios::tcsetattr(&tty, rustix::termios::OptionalActions::Now, &before);
    let _best_effort = writer.write_all(b"\n");
    restored.context("turning the terminal's echo back on")?;
    read
}

/// Reads one line, without its line end, into a buffer that wipes itself. It reads one byte at a time, so
/// that no buffer outside this one, such as a `BufReader`'s, keeps a copy of the secret; a terminal in
/// canonical mode hands the line over at once anyway. A line longer than `max` bytes stops being read at
/// one byte past it, which the caller refuses.
pub(crate) fn read_line(reader: &mut impl Read, max: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(max.saturating_add(1)));
    let mut byte = Zeroizing::new([0_u8; 1]);
    while line.len() <= max {
        if reader.read(byte.as_mut_slice())? == 0 {
            break;
        }
        let [read] = *byte;
        if read == b'\n' {
            break;
        }
        line.push(read);
    }
    Ok(line)
}

/// The admin directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminDir {
    root: PathBuf,
}

impl AdminDir {
    /// The directory at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The sealed authority key.
    pub fn key_path(&self) -> PathBuf {
        self.root.join("authority.key")
    }

    /// The authority's public key, kept beside the sealed key.
    pub fn public_key_path(&self) -> PathBuf {
        self.root.join("authority.pub")
    }

    /// The serial and hash of the last roster signed here.
    pub fn last_signed_path(&self) -> PathBuf {
        self.root.join("last-signed")
    }

    /// The last roster signed here, as signed.
    pub fn signed_roster_path(&self) -> PathBuf {
        self.root.join("last-signed.roster")
    }

    /// Whether an authority key exists here.
    pub fn has_key(&self) -> bool {
        self.key_path().exists()
    }

    /// Creates the directory with mode 0700 if it is absent and checks that a file can be created in it,
    /// so that `init` learns of a directory it cannot write before the agent is given its mesh.
    pub fn prepare(&self) -> anyhow::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        let probe = self.root.join(".write-probe");
        drop(
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&probe)
                .with_context(|| format!("{} cannot be written", self.root.display()))?,
        );
        fs::remove_file(&probe).with_context(|| format!("removing {}", probe.display()))
    }

    /// Seals `key` under `passphrase` into a new key file; an existing one is never replaced.
    ///
    /// The Argon2id parameters are the floor of DESIGN.md section 13.1, RFC 9106's second option: 64 MiB
    /// and 3 passes (decision-log row 91).
    pub fn create_key(&self, key: &AuthoritySecretKey, passphrase: &Passphrase) -> anyhow::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        seal_key_to(&self.key_path(), key, passphrase)
    }

    /// Opens the key file with `passphrase`.
    pub fn open_key(&self, passphrase: &Passphrase) -> anyhow::Result<AuthoritySecretKey> {
        let path = self.key_path();
        open_key_file(&path, passphrase).with_context(|| {
            format!(
                "reading the authority key {}; `hopak admin init` creates it",
                path.display()
            )
        })
    }

    /// The authority's public key kept here, if one is. It is read as written, the wire form of the key, and
    /// trusted as the sealed key is: both are files of this directory.
    pub fn public_key(&self) -> anyhow::Result<Option<SigPublicKey>> {
        let path = self.public_key_path();
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        let mut bytes = Vec::new();
        file.take(MAX_PUBLIC_KEY)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        let key = SigPublicKey::try_from(bytes.as_slice()).with_context(|| {
            format!(
                "{} holds no public key; the next command that unseals the authority key writes it again",
                path.display()
            )
        })?;
        Ok(Some(key))
    }

    /// Keeps `key` as the authority's public key, unless this directory keeps it already: a missing file,
    /// one that cannot be read and one with another key are written again. Whether it was written.
    pub fn keep_public_key(&self, key: SigPublicKey) -> anyhow::Result<bool> {
        if matches!(self.public_key(), Ok(Some(kept)) if kept == key) {
            return Ok(false);
        }
        write_synced(&self.public_key_path(), &key.to_wire())?;
        Ok(true)
    }

    /// The last roster signed here, if any.
    pub fn last_signed(&self) -> anyhow::Result<Option<(Serial, RosterHash)>> {
        let path = self.last_signed_path();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        parse_last_signed(&text)
            .map(Some)
            .with_context(|| format!("{} is not as hopak writes it", path.display()))
    }

    /// The copy of the last roster signed here, if one is kept. It is not verified here: the caller checks
    /// it against the authority key and against `last-signed`.
    pub fn signed_roster(&self) -> anyhow::Result<Option<wire::Signed>> {
        let path = self.signed_roster_path();
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        let mut bytes = Vec::new();
        file.take(MAX_SIGNED_ROSTER.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SIGNED_ROSTER {
            bail!("{} is longer than {MAX_SIGNED_ROSTER} bytes", path.display());
        }
        let signed = wire::Signed::decode(bytes.as_slice())
            .with_context(|| format!("{} holds no signed object", path.display()))?;
        Ok(Some(signed))
    }

    /// Records the roster just signed, crash-consistently: first its copy, then `last-signed`. A crash
    /// between the two leaves a copy that `last-signed` does not name, which is never handed out, and a
    /// roster that never left this process.
    pub fn record_signed(
        &self,
        serial: Serial,
        hash: RosterHash,
        signed: &wire::Signed,
    ) -> anyhow::Result<()> {
        write_synced(&self.signed_roster_path(), &signed.encode_to_vec())?;
        let text = format!("serial {serial}\nhash {}\n", hex(hash.as_bytes()));
        write_synced(&self.last_signed_path(), text.as_bytes())
    }
}

/// Seals `key` under `passphrase` into a new file at `path` with mode 0600; an existing file is never
/// replaced.
pub fn seal_key_to(path: &Path, key: &AuthoritySecretKey, passphrase: &Passphrase) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    random(&mut salt, "a salt")?;
    random(&mut nonce, "a nonce")?;
    let sealed = seal::seal(
        passphrase,
        key.expose_bytes(),
        SealParams::RFC9106_SECOND,
        salt,
        nonce,
    )
    .context("sealing the authority key")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}; an existing key is never replaced", path.display()))?;
    file.write_all(&sealed)?;
    file.sync_all()?;
    sync_dir(path)
}

/// Opens a sealed authority key file at `path` with `passphrase`.
pub fn open_key_file(path: &Path, passphrase: &Passphrase) -> anyhow::Result<AuthoritySecretKey> {
    let sealed = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let opened = seal::open(passphrase, &sealed).with_context(|| format!("opening {}", path.display()))?;
    AuthoritySecretKey::try_from(opened.expose_bytes())
        .with_context(|| format!("{} holds no authority key", path.display()))
}

/// Writes `bytes` to `path` with mode 0600 through a synced temporary file and a rename.
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("writing {}", temporary.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path).with_context(|| format!("writing {}", path.display()))?;
    sync_dir(path)
}

fn sync_dir(path: &Path) -> anyhow::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

/// Reads `serial N` and `hash HEX`, the two lines [`AdminDir::record_signed`] writes.
fn parse_last_signed(text: &str) -> anyhow::Result<(Serial, RosterHash)> {
    let mut lines = text.lines();
    let serial = lines
        .next()
        .and_then(|line| line.strip_prefix("serial "))
        .and_then(|number| number.parse::<u64>().ok())
        .context("no serial line")?;
    let hash = lines
        .next()
        .and_then(|line| line.strip_prefix("hash "))
        .and_then(parse_hex)
        .and_then(|bytes| RosterHash::try_from(bytes.as_slice()).ok())
        .context("no hash line")?;
    Ok((Serial::from(serial), hash))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn the_key_seals_opens_and_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let admin = AdminDir::new(dir.path().join("admin"));
        let key = AuthoritySecretKey::from_bytes(&[0xA0; 32]);
        let passphrase = || Passphrase::from_bytes(b"correct horse".to_vec());
        admin.create_key(&key, &passphrase()).unwrap();
        let opened = admin.open_key(&passphrase()).unwrap();
        assert_eq!(opened.public_key(), key.public_key());
        let err = admin
            .open_key(&Passphrase::from_bytes(b"wrong".to_vec()))
            .unwrap_err();
        assert!(format!("{err:#}").contains("passphrase"), "{err:#}");
        assert!(admin.create_key(&key, &passphrase()).is_err());
        let sealed = fs::read(admin.key_path()).unwrap();
        assert!(!sealed.windows(32).any(|window| window == [0xA0; 32]));
    }

    #[test]
    fn the_public_key_is_kept_once_and_written_again_when_it_names_another_key_or_none() {
        let dir = tempfile::tempdir().unwrap();
        let admin = AdminDir::new(dir.path());
        let key = AuthoritySecretKey::from_bytes(&[0xA0; 32]).public_key();
        assert_eq!(admin.public_key().unwrap(), None);
        assert!(admin.keep_public_key(key).unwrap());
        assert_eq!(admin.public_key().unwrap(), Some(key));
        let path = admin.public_key_path();
        assert_eq!(fs::read(&path).unwrap(), key.to_wire());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!admin.keep_public_key(key).unwrap(), "kept already");

        let other = AuthoritySecretKey::from_bytes(&[0xA1; 32]).public_key();
        fs::write(&path, other.to_wire()).unwrap();
        assert!(admin.keep_public_key(key).unwrap());
        assert_eq!(admin.public_key().unwrap(), Some(key));
        // A file that holds no key, a cut one and a longer one: refused when read, and written again.
        let mut longer = key.to_wire();
        longer.push(0);
        let cut = key.to_wire()[..32].to_vec();
        for bad in [Vec::new(), cut, longer, vec![0x7F; 200]] {
            fs::write(&path, &bad).unwrap();
            let err = admin.public_key().unwrap_err();
            assert!(format!("{err:#}").contains("holds no public key"), "{err:#}");
            assert!(admin.keep_public_key(key).unwrap());
            assert_eq!(admin.public_key().unwrap(), Some(key));
        }
    }

    #[test]
    fn a_line_is_read_without_reading_past_it_and_ends_at_the_bound() {
        // Nothing past the line end is taken from the reader: no other buffer holds what follows it.
        let mut input: &[u8] = b"secret words\nwhat follows";
        assert_eq!(
            read_line(&mut input, MAX_PASSPHRASE).unwrap().as_slice(),
            b"secret words"
        );
        assert_eq!(input, b"what follows");
        let mut input: &[u8] = b"no line end";
        assert_eq!(
            read_line(&mut input, MAX_PASSPHRASE).unwrap().as_slice(),
            b"no line end"
        );
        let long = vec![b'x'; MAX_PASSPHRASE + 10];
        let mut input = long.as_slice();
        assert_eq!(
            read_line(&mut input, MAX_PASSPHRASE).unwrap().len(),
            MAX_PASSPHRASE + 1
        );
    }

    #[test]
    fn last_signed_reads_back_and_a_file_passphrase_takes_its_first_line() {
        let dir = tempfile::tempdir().unwrap();
        let admin = AdminDir::new(dir.path());
        assert_eq!(admin.last_signed().unwrap(), None);
        assert_eq!(admin.signed_roster().unwrap(), None);
        let hash = RosterHash::from_bytes([0x33; 32]);
        let signed = wire::Signed {
            kind: 1,
            payload: vec![0x5A; 40],
            key_id: vec![0x01; 8],
            alg: 1,
            sig: vec![0x02; 64],
        };
        admin.record_signed(Serial::from(7), hash, &signed).unwrap();
        assert_eq!(admin.last_signed().unwrap(), Some((Serial::from(7), hash)));
        assert_eq!(
            admin.signed_roster().unwrap(),
            Some(signed),
            "the copy reads back as written"
        );
        for path in [admin.last_signed_path(), admin.signed_roster_path()] {
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        for name in ["last-signed.tmp", "last-signed.roster.tmp"] {
            assert!(!dir.path().join(name).exists(), "{name} is left");
        }
        fs::write(admin.signed_roster_path(), vec![0x0A; 300 * 1024]).unwrap();
        let err = admin.signed_roster().unwrap_err();
        assert!(format!("{err:#}").contains("longer than"), "{err:#}");
        fs::write(admin.last_signed_path(), "serial x\n").unwrap();
        let _err = admin.last_signed().unwrap_err();

        let file = dir.path().join("pass");
        fs::write(&file, "secret words\nignored\n").unwrap();
        let source = PassphraseSource::File(file.clone());
        let key = AuthoritySecretKey::from_bytes(&[0xA1; 32]);
        let admin = AdminDir::new(dir.path().join("a"));
        admin.create_key(&key, &source.read("", false).unwrap()).unwrap();
        let same = Passphrase::from_bytes(b"secret words".to_vec());
        let _key = admin.open_key(&same).unwrap();
        fs::write(&file, "\n").unwrap();
        assert!(source.read("", false).is_err(), "an empty passphrase is refused");
    }
}
