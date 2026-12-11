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

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
#[cfg(target_os = "linux")]
use hopak_keystore::TssTpmBackend;
use hopak_keystore::{
    AuthoritySigner, DEFAULT_PCR_SLOTS, KeystoreError, MockTpmBackend, SoftwareAuthoritySigner, TpmAuthMode,
    TpmAuthorityBundle, TpmHybridAuthoritySigner, TpmProvisionEntropy,
};
use hopak_proto::{MeshId, RevocationList, Roster, RosterHash, Serial, SigAlg, SigPublicKey, wire};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN, SealPurpose, SealV2Context};
use hopak_trust::{AuthoritySecretKey, Passphrase, SealParams, Signed};
use hopakd::random;
use hopakd::text::{hex, parse_hex};
use prost::Message;
use zeroize::Zeroizing;

use crate::secret_file::write_atomic_0600;

/// The longest passphrase read, in bytes.
const MAX_PASSPHRASE: usize = 1024;
/// The largest copy of a signed roster read: a control frame (DESIGN.md section 4.2).
const MAX_SIGNED_ROSTER: u64 = 256 * 1024;
/// The longest public key file read: accommodates classical `Ed25519` (33 B) and hybrid/PQC
/// `ML-DSA-87` wire public keys (`<= 2626` B) while still bounding untrusted disk reads.
const MAX_PUBLIC_KEY: u64 = 4096;
/// Prefix written by `SoftwareAuthoritySigner::export_secret_bytes` ahead of `(alg_u8 || seeds)`.
const SOFTWARE_KEY_PREFIX: &[u8; 8] = b"hpkakey1";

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
                let content = crate::secret_file::read_bounded_0600(
                    path,
                    MAX_PASSPHRASE.saturating_add(256),
                    "passphrase",
                )
                .with_context(|| format!("reading the passphrase file {}", path.display()))?;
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

    /// Reads a passphrase for sealing a software authority key, enforcing the `DESIGN.md` row 171
    /// software passphrase floor (`>= 16` bytes, `>= 6` distinct bytes, non-sequential) whenever read
    /// interactively from a terminal or when `enforce_policy` is `true`.
    pub fn read_for_software_seal(&self, prompt: &str, enforce_policy: bool) -> anyhow::Result<Passphrase> {
        let pass = self.read(prompt, true)?;
        if enforce_policy || matches!(self, Self::Terminal) {
            pass.validate_software_policy()
                .context("passphrase does not meet the authority security floor")?;
        }
        Ok(pass)
    }

    /// Reads an owner PIN for provisioning a hardware TPM 2.0 authority key (`>= 8` bytes).
    pub fn read_for_tpm_pin(&self, prompt: &str, confirm: bool) -> anyhow::Result<Passphrase> {
        let pin = self.read(prompt, confirm)?;
        pin.validate_hardware_pin()
            .context("TPM owner PIN does not meet the minimum length floor")?;
        Ok(pin)
    }
}

/// Parses `MemAvailable:` (in KiB) from Linux `/proc/meminfo` text.
pub fn parse_memavailable_kib(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let digits = rest.split_whitespace().next()?;
            return digits.parse::<u64>().ok();
        }
    }
    None
}

/// Reads available host RAM in KiB from `/proc/meminfo` when available.
pub fn available_ram_kib() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    parse_memavailable_kib(&text)
}

/// Selects RAM-adaptive `Argon2id` parameters for interactive human sealing while keeping
/// file-driven test invocations at the `RFC9106_SECOND` floor (`64` MiB, `3` passes).
pub fn adaptive_seal_params(source: &PassphraseSource) -> SealParams {
    match source {
        PassphraseSource::Terminal => available_ram_kib()
            .map(SealParams::for_available_ram_kib)
            .unwrap_or(SealParams::RFC9106_SECOND),
        PassphraseSource::File(_) => SealParams::RFC9106_SECOND,
    }
}

/// Authority key custody mode reported to CLI prompts, `hopak-signerd`, and `hopak-web`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyMode {
    /// Hardware TPM 2.0 `HybridP256MlDsa87` bound to PCR `[0, 2, 7]` only (no PIN/passphrase).
    TpmPcrOnly,
    /// Hardware TPM 2.0 `HybridP256MlDsa87` bound to PCR `[0, 2, 7]` plus TPM-throttled owner PIN.
    TpmPin,
    /// Software authority key sealed in `hpkseal` v2 (`SealPurpose::AuthorityKey`).
    SoftwareV2,
    /// Legacy software `Ed25519` authority key sealed in `hpkseal` v1.
    SoftwareV1,
    /// No authority key or TPM bundle exists in this admin directory yet.
    None,
}

impl CustodyMode {
    /// Wire identifier used by `hopak-signerd` and `hopak-web` JSON DTOs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TpmPcrOnly => "tpm_pcr_only",
            Self::TpmPin => "tpm_pin",
            Self::SoftwareV2 => "software_v2",
            Self::SoftwareV1 => "software_v1",
            Self::None => "none",
        }
    }

    /// Whether unlocking this authority key requires a human secret (PIN or passphrase).
    #[inline]
    pub const fn requires_secret(self) -> bool {
        matches!(self, Self::TpmPin | Self::SoftwareV2 | Self::SoftwareV1)
    }

    /// Interactive terminal prompt tailored to the custody mode.
    #[inline]
    pub const fn unlock_prompt(self) -> &'static str {
        match self {
            Self::TpmPin => "TPM 2.0 owner PIN for the authority key: ",
            Self::TpmPcrOnly | Self::SoftwareV2 | Self::SoftwareV1 | Self::None => {
                "passphrase of the authority key: "
            }
        }
    }
}

/// Non-secret custody metadata inspected from `<admin-dir>` without unlocking the authority key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyInfo {
    /// Active custody backend and unlock requirement.
    pub mode: CustodyMode,
    /// Signature algorithm of the active authority key, if readable without unsealing.
    pub algorithm: Option<SigAlg>,
}

impl CustodyInfo {
    /// Whether unlocking requires a secret (PIN or passphrase).
    #[inline]
    pub const fn requires_secret(self) -> bool {
        self.mode.requires_secret()
    }

    /// Algorithm display name for JSON DTOs (`"HybridP256MlDsa87"`, `"HybridEd25519MlDsa87"`, etc.).
    pub fn algorithm_name(self) -> Option<String> {
        self.algorithm.map(|a| format!("{a:?}"))
    }
}

/// Local authority signing backend held in-process by `hopak admin` or `hopak-signerd`.
pub enum LocalAuthoritySigner {
    /// Passphrase-sealed software authority key (`Ed25519`, `MlDsa87`, or `HybridEd25519MlDsa87`).
    Software(SoftwareAuthoritySigner),
    /// Linux hardware TPM 2.0 `HybridP256MlDsa87` authority key (`/dev/tpmrm0`).
    #[cfg(target_os = "linux")]
    Tpm(Box<TpmHybridAuthoritySigner<TssTpmBackend>>),
    /// Deterministic mock TPM 2.0 `HybridP256MlDsa87` authority key (unprivileged tests).
    MockTpm(Box<TpmHybridAuthoritySigner<MockTpmBackend>>),
}

impl LocalAuthoritySigner {
    /// Returns the custody mode represented by this unlocked signer.
    pub const fn custody_mode(&self) -> CustodyMode {
        match self {
            Self::Software(_) => CustodyMode::SoftwareV2,
            #[cfg(target_os = "linux")]
            Self::Tpm(s) => match s.auth_mode() {
                TpmAuthMode::PcrOnly => CustodyMode::TpmPcrOnly,
                TpmAuthMode::PcrAndPin => CustodyMode::TpmPin,
            },
            Self::MockTpm(s) => match s.auth_mode() {
                TpmAuthMode::PcrOnly => CustodyMode::TpmPcrOnly,
                TpmAuthMode::PcrAndPin => CustodyMode::TpmPin,
            },
        }
    }
}

impl fmt::Debug for LocalAuthoritySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAuthoritySigner")
            .field("alg", &self.public_key().alg())
            .field("key_id", &self.public_key().key_id())
            .finish_non_exhaustive()
    }
}

impl AuthoritySigner for LocalAuthoritySigner {
    fn public_key(&self) -> &SigPublicKey {
        match self {
            Self::Software(s) => s.public_key(),
            #[cfg(target_os = "linux")]
            Self::Tpm(s) => s.public_key(),
            Self::MockTpm(s) => s.public_key(),
        }
    }

    fn sign_roster(&mut self, roster: &Roster) -> Result<Signed<Roster>, KeystoreError> {
        match self {
            Self::Software(s) => s.sign_roster(roster),
            #[cfg(target_os = "linux")]
            Self::Tpm(s) => s.sign_roster(roster),
            Self::MockTpm(s) => s.sign_roster(roster),
        }
    }

    fn sign_crl(&mut self, crl: &RevocationList) -> Result<Signed<RevocationList>, KeystoreError> {
        match self {
            Self::Software(s) => s.sign_crl(crl),
            #[cfg(target_os = "linux")]
            Self::Tpm(s) => s.sign_crl(crl),
            Self::MockTpm(s) => s.sign_crl(crl),
        }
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

    /// The TPM 2.0 `hpktpm01` authority bundle, when provisioned via `hopak admin authority init-tpm`.
    pub fn tpm_bundle_path(&self) -> PathBuf {
        self.root.join("authority.tpm")
    }

    /// Default per-admin-dir `AF_UNIX` socket path used when `hopak admin signerd` runs in this dir.
    pub fn signer_socket_path(&self) -> PathBuf {
        self.root.join("signer.sock")
    }

    /// Optional mock-TPM SRK seed file used by unprivileged integration tests (`--mock-tpm-state`).
    pub fn mock_tpm_srk_path(&self) -> PathBuf {
        self.root.join("mock-tpm.srk")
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

    /// Whether an authority key or TPM bundle exists here.
    pub fn has_key(&self) -> bool {
        self.key_path().exists() || self.tpm_bundle_path().exists()
    }

    /// Whether a TPM 2.0 `authority.tpm` bundle exists here.
    pub fn has_tpm_bundle(&self) -> bool {
        self.tpm_bundle_path().exists()
    }

    /// Inspects custody mode and signature algorithm from disk headers without unsealing any secret.
    pub fn custody_info(&self) -> CustodyInfo {
        let tpm_path = self.tpm_bundle_path();
        if tpm_path.exists() {
            if let Ok(raw) = fs::read(&tpm_path)
                && let Ok(bundle) = TpmAuthorityBundle::decode(&raw)
            {
                let mode = match bundle.auth_mode {
                    TpmAuthMode::PcrOnly => CustodyMode::TpmPcrOnly,
                    TpmAuthMode::PcrAndPin => CustodyMode::TpmPin,
                };
                return CustodyInfo {
                    mode,
                    algorithm: Some(SigAlg::HybridP256MlDsa87),
                };
            }
            return CustodyInfo {
                mode: CustodyMode::TpmPin,
                algorithm: Some(SigAlg::HybridP256MlDsa87),
            };
        }
        let key_path = self.key_path();
        if key_path.exists() {
            let mode = fs::read(&key_path)
                .ok()
                .and_then(|raw| seal::peek_v2_header(&raw).ok())
                .map(|v2| {
                    if v2.is_some() {
                        CustodyMode::SoftwareV2
                    } else {
                        CustodyMode::SoftwareV1
                    }
                })
                .unwrap_or(CustodyMode::SoftwareV2);
            let algorithm = self.public_key().ok().flatten().map(|pk| pk.alg());
            return CustodyInfo { mode, algorithm };
        }
        CustodyInfo {
            mode: CustodyMode::None,
            algorithm: None,
        }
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
    /// Uses `hpkseal` v2 (`SealPurpose::AuthorityKey`) with `SealParams::RFC9106_SECOND` (`64` MiB,
    /// `3` passes).
    pub fn create_key(&self, key: &AuthoritySecretKey, passphrase: &Passphrase) -> anyhow::Result<()> {
        self.create_key_for_mesh(key, passphrase, None, SealParams::RFC9106_SECOND)
    }

    /// Seals `signer` (`Ed25519`, `MlDsa87`, or `HybridEd25519MlDsa87`) into `<admin-dir>/authority.key`
    /// in `hpkseal` v2 (`SealPurpose::AuthorityKey`), refusing to overwrite an existing key file.
    pub fn create_software_signer(
        &self,
        signer: &SoftwareAuthoritySigner,
        passphrase: &Passphrase,
        mesh_id: Option<MeshId>,
        params: SealParams,
    ) -> anyhow::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        seal_software_signer_to(&self.key_path(), signer, passphrase, mesh_id, params, false)
    }

    /// Seals `key` under `passphrase` in `hpkseal` v2 bound to `mesh_id` and `params`.
    pub fn create_key_for_mesh(
        &self,
        key: &AuthoritySecretKey,
        passphrase: &Passphrase,
        mesh_id: Option<MeshId>,
        params: SealParams,
    ) -> anyhow::Result<()> {
        let signer = SoftwareAuthoritySigner::from_ed25519_seed(*key.expose_bytes())
            .context("preparing Ed25519 authority signer")?;
        self.create_software_signer(&signer, passphrase, mesh_id, params)
    }

    /// Opens a legacy or v2 `Ed25519` authority key file with `passphrase`.
    pub fn open_key(&self, passphrase: &Passphrase) -> anyhow::Result<AuthoritySecretKey> {
        let path = self.key_path();
        open_key_file(&path, passphrase).with_context(|| {
            format!(
                "reading the authority key {}; `hopak admin init` creates it",
                path.display()
            )
        })
    }

    /// Opens the authority signer stored in this admin directory (`authority.tpm` when present,
    /// otherwise `authority.key`), verifying `expected_mesh` against the `hpkseal` v2 header.
    ///
    /// Pass `passphrase = None` when unlocking a PIN-less PCR-only TPM bundle.
    pub fn open_signer(
        &self,
        passphrase: Option<&Passphrase>,
        expected_mesh: Option<MeshId>,
    ) -> anyhow::Result<LocalAuthoritySigner> {
        let tpm_path = self.tpm_bundle_path();
        if tpm_path.exists() {
            let pin = passphrase
                .filter(|p| !p.is_empty())
                .map(PassphraseCloneExt::clone_passphrase_via_expose);
            return self.open_tpm_signer(pin, expected_mesh);
        }
        let path = self.key_path();
        open_signer_file(&path, passphrase, expected_mesh).with_context(|| {
            format!(
                "reading the authority key {}; `hopak admin init` creates it",
                path.display()
            )
        })
    }

    fn open_tpm_signer(
        &self,
        pin: Option<Passphrase>,
        expected_mesh: Option<MeshId>,
    ) -> anyhow::Result<LocalAuthoritySigner> {
        let bundle_path = self.tpm_bundle_path();
        let raw = fs::read(&bundle_path)
            .with_context(|| format!("reading TPM authority bundle {}", bundle_path.display()))?;
        let bundle = TpmAuthorityBundle::decode(&raw)
            .with_context(|| format!("decoding TPM authority bundle {}", bundle_path.display()))?;
        let mock_srk_path = self.mock_tpm_srk_path();
        if mock_srk_path.exists() {
            let srk_bytes = Zeroizing::new(
                fs::read(&mock_srk_path)
                    .with_context(|| format!("reading mock TPM SRK {}", mock_srk_path.display()))?,
            );
            let srk: [u8; 32] = srk_bytes
                .as_slice()
                .try_into()
                .map_err(|_err| anyhow::anyhow!("mock TPM SRK file must be 32 bytes"))?;
            let backend = MockTpmBackend::new(srk);
            let signer = TpmHybridAuthoritySigner::unlock(backend, pin, expected_mesh, &bundle)
                .context("unlocking mock-TPM hybrid authority key")?;
            return Ok(LocalAuthoritySigner::MockTpm(Box::new(signer)));
        }
        #[cfg(target_os = "linux")]
        {
            let backend = TssTpmBackend::from_env_or_default().context("opening /dev/tpmrm0")?;
            let signer = TpmHybridAuthoritySigner::unlock(backend, pin, expected_mesh, &bundle)
                .context("unlocking TPM 2.0 hybrid authority key")?;
            Ok(LocalAuthoritySigner::Tpm(Box::new(signer)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _unused = (pin, expected_mesh, bundle);
            bail!("hardware TPM 2.0 authority keys require Linux (/dev/tpmrm0)")
        }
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
        file.take(MAX_PUBLIC_KEY.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PUBLIC_KEY {
            bail!(
                "{} holds no public key (exceeds {MAX_PUBLIC_KEY} bytes)",
                path.display()
            );
        }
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
    pub fn keep_public_key(&self, key: &SigPublicKey) -> anyhow::Result<bool> {
        if matches!(self.public_key(), Ok(Some(ref kept)) if kept == key) {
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

trait PassphraseCloneExt {
    fn clone_passphrase_via_expose(&self) -> Passphrase;
}

impl PassphraseCloneExt for Passphrase {
    fn clone_passphrase_via_expose(&self) -> Passphrase {
        Passphrase::from_bytes(self.expose_bytes().to_vec())
    }
}

/// Seals `signer` under `passphrase` into `path` with mode `0600` (`hpkseal` v2,
/// `SealPurpose::AuthorityKey`). When `replace` is `false`, refuses to overwrite an existing file;
/// when `replace` is `true`, swaps atomically via CSPRNG temp file + `O_NOFOLLOW` + directory sync.
pub fn seal_software_signer_to(
    path: &Path,
    signer: &SoftwareAuthoritySigner,
    passphrase: &Passphrase,
    mesh_id: Option<MeshId>,
    params: SealParams,
    replace: bool,
) -> anyhow::Result<()> {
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
    let sealed = signer
        .seal(passphrase, mesh_id, params, salt, nonce)
        .context("sealing the authority key")?;
    if replace {
        return write_atomic_0600(path, &sealed);
    }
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

/// Seals `key` under `passphrase` into a new file at `path` with mode 0600 (`hpkseal` v2,
/// `SealPurpose::AuthorityKey`); an existing file is never replaced.
pub fn seal_key_to(path: &Path, key: &AuthoritySecretKey, passphrase: &Passphrase) -> anyhow::Result<()> {
    let signer = SoftwareAuthoritySigner::from_ed25519_seed(*key.expose_bytes())
        .context("preparing Ed25519 authority signer")?;
    seal_software_signer_to(path, &signer, passphrase, None, SealParams::RFC9106_SECOND, false)
}

/// Inspects a single sealed authority file (`authority.tpm` or `authority.key`) without unlocking it.
pub fn inspect_signer_file(path: &Path) -> CustodyInfo {
    let Ok(raw) = fs::read(path) else {
        return CustodyInfo {
            mode: CustodyMode::None,
            algorithm: None,
        };
    };
    if raw.starts_with(b"hpktpm01") {
        let mode = TpmAuthorityBundle::decode(&raw).map_or(CustodyMode::TpmPin, |b| match b.auth_mode {
            TpmAuthMode::PcrOnly => CustodyMode::TpmPcrOnly,
            TpmAuthMode::PcrAndPin => CustodyMode::TpmPin,
        });
        return CustodyInfo {
            mode,
            algorithm: Some(SigAlg::HybridP256MlDsa87),
        };
    }
    let mode = seal::peek_v2_header(&raw)
        .ok()
        .map(|v2| {
            if v2.is_some() {
                CustodyMode::SoftwareV2
            } else {
                CustodyMode::SoftwareV1
            }
        })
        .unwrap_or(CustodyMode::SoftwareV2);
    CustodyInfo {
        mode,
        algorithm: None,
    }
}

/// Provisions a new TPM 2.0 `HybridP256MlDsa87` authority signer (hardware `/dev/tpmrm0`, or in-process
/// mock TPM when `mock_tpm_state` is `true`) and returns `(unlocked_signer, encoded_bundle)`.
pub fn provision_tpm_signer(
    admin: &AdminDir,
    pin: Option<Passphrase>,
    mesh_id: Option<MeshId>,
    params: SealParams,
    mock_tpm_state: bool,
) -> anyhow::Result<(LocalAuthoritySigner, Vec<u8>)> {
    let mut kek = Zeroizing::new([0_u8; 32]);
    let mut pq_seed = Zeroizing::new([0_u8; 32]);
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    random(kek.as_mut_slice(), "TPM KEK")?;
    random(pq_seed.as_mut_slice(), "TPM ML-DSA-87 seed")?;
    random(&mut salt, "hpkseal v2 salt")?;
    random(&mut nonce, "hpkseal v2 nonce")?;
    let entropy = TpmProvisionEntropy {
        kek: *kek,
        mldsa87_seed: *pq_seed,
        seal_salt: salt,
        seal_nonce: nonce,
    };
    if mock_tpm_state {
        let srk_path = admin.mock_tpm_srk_path();
        let srk: [u8; 32] = if srk_path.exists() {
            let raw = Zeroizing::new(fs::read(&srk_path).context("reading mock-tpm.srk")?);
            raw.as_slice()
                .try_into()
                .map_err(|_err| anyhow::anyhow!("mock-tpm.srk must be 32 bytes"))?
        } else {
            let mut fresh = [0_u8; 32];
            random(&mut fresh, "mock TPM SRK")?;
            write_atomic_0600(&srk_path, &fresh)?;
            fresh
        };
        let backend = MockTpmBackend::new(srk);
        let (signer, bundle) =
            TpmHybridAuthoritySigner::provision(backend, pin, mesh_id, DEFAULT_PCR_SLOTS, params, &entropy)
                .context("provisioning mock-TPM HybridP256MlDsa87 authority key")?;
        let encoded = bundle.encode().context("encoding TPM authority bundle")?;
        return Ok((LocalAuthoritySigner::MockTpm(Box::new(signer)), encoded));
    }
    #[cfg(target_os = "linux")]
    {
        let backend = TssTpmBackend::from_env_or_default().context("opening /dev/tpmrm0")?;
        let (signer, bundle) =
            TpmHybridAuthoritySigner::provision(backend, pin, mesh_id, DEFAULT_PCR_SLOTS, params, &entropy)
                .context("provisioning TPM 2.0 HybridP256MlDsa87 authority key")?;
        let encoded = bundle.encode().context("encoding TPM authority bundle")?;
        Ok((LocalAuthoritySigner::Tpm(Box::new(signer)), encoded))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _unused = (admin, pin, mesh_id, params, entropy);
        bail!("hardware TPM 2.0 provisioning requires Linux (/dev/tpmrm0)")
    }
}

/// Opens a sealed authority signer file (`authority.key` or `authority.tpm`) at `path`.
pub fn open_signer_file(
    path: &Path,
    passphrase: Option<&Passphrase>,
    expected_mesh: Option<MeshId>,
) -> anyhow::Result<LocalAuthoritySigner> {
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if raw.starts_with(b"hpktpm01") {
        let bundle = TpmAuthorityBundle::decode(&raw)
            .with_context(|| format!("decoding TPM bundle {}", path.display()))?;
        let pin = passphrase
            .filter(|p| !p.is_empty())
            .map(PassphraseCloneExt::clone_passphrase_via_expose);
        #[cfg(target_os = "linux")]
        {
            let backend = TssTpmBackend::from_env_or_default().context("opening /dev/tpmrm0")?;
            let signer = TpmHybridAuthoritySigner::unlock(backend, pin, expected_mesh, &bundle)
                .with_context(|| format!("unlocking TPM bundle {}", path.display()))?;
            return Ok(LocalAuthoritySigner::Tpm(Box::new(signer)));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _unused = (expected_mesh, bundle, pin);
            bail!("TPM bundle {} requires Linux (/dev/tpmrm0)", path.display());
        }
    }
    let Some(pass) = passphrase else {
        bail!("{} requires a passphrase to unlock", path.display());
    };
    let signer = SoftwareAuthoritySigner::open(pass, expected_mesh, &raw)
        .with_context(|| format!("opening {}", path.display()))?;
    Ok(LocalAuthoritySigner::Software(signer))
}

/// Opens a sealed `Ed25519` authority key file at `path` with `passphrase` (accepting both `hpkseal`
/// v2 `SealPurpose::AuthorityKey` and legacy `hpkseal` v1 32-byte payloads).
pub fn open_key_file(path: &Path, passphrase: &Passphrase) -> anyhow::Result<AuthoritySecretKey> {
    let sealed = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let ctx = SealV2Context::software(SealPurpose::AuthorityKey, None);
    let opened =
        seal::open_any(passphrase, ctx, &sealed).with_context(|| format!("opening {}", path.display()))?;
    let bytes = opened.expose_bytes();
    if let Some(rest) = bytes.strip_prefix(SOFTWARE_KEY_PREFIX) {
        let Some((&alg, seed)) = rest.split_first() else {
            bail!("{} holds a truncated software key payload", path.display());
        };
        if alg != 1 {
            bail!(
                "{} holds a post-quantum/hybrid authority key (alg={alg}); use `hopak admin signerd` or CLI \
                 authority commands",
                path.display()
            );
        }
        return AuthoritySecretKey::try_from(seed)
            .with_context(|| format!("{} holds no Ed25519 authority key", path.display()));
    }
    AuthoritySecretKey::try_from(bytes).with_context(|| format!("{} holds no authority key", path.display()))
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
        assert!(admin.keep_public_key(&key).unwrap());
        assert_eq!(admin.public_key().unwrap(), Some(key.clone()));
        let path = admin.public_key_path();
        assert_eq!(fs::read(&path).unwrap(), key.to_wire());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!admin.keep_public_key(&key).unwrap(), "kept already");

        let other = AuthoritySecretKey::from_bytes(&[0xA1; 32]).public_key();
        fs::write(&path, other.to_wire()).unwrap();
        assert!(admin.keep_public_key(&key).unwrap());
        assert_eq!(admin.public_key().unwrap(), Some(key.clone()));
        // A file that holds no key, a cut one and a longer one: refused when read, and written again.
        let mut longer = key.to_wire();
        longer.push(0);
        let cut = key.to_wire()[..32].to_vec();
        for bad in [Vec::new(), cut, longer, vec![0x7F; 200]] {
            fs::write(&path, &bad).unwrap();
            let err = admin.public_key().unwrap_err();
            assert!(format!("{err:#}").contains("holds no public key"), "{err:#}");
            assert!(admin.keep_public_key(&key).unwrap());
            assert_eq!(admin.public_key().unwrap(), Some(key.clone()));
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
