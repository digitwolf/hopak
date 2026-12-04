//! Offline Owner Root CA tooling (`hopak admin quic-ca`) for `CertMode::OwnerCa` CNSA 2.0
//! post-quantum QUIC participant certificates (`ML-DSA-87` / `ML-DSA-65`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context, bail};
use hopak_proto::WgPublicKey;
use hopak_quinn::{CaSecretSeed, OwnerCaSigner, SECRET_LEN, derive_participant_spki};
use hopakd::{NodeKeys, Random, StateDir};
use zeroize::Zeroizing;

use crate::args::{QuicCaExportArgs, QuicCaInitArgs, QuicCaIssueArgs};

/// Writes a secret file with `0600` permissions.
fn write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating secret file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

/// Writes a public DER file (`0644`).
fn write_public_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn read_ca_seed(path: &Path) -> anyhow::Result<CaSecretSeed> {
    let raw = Zeroizing::new(fs::read(path).with_context(|| format!("reading CA seed {}", path.display()))?);
    let seed: [u8; SECRET_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_err| anyhow::anyhow!("CA seed {} must be exactly {SECRET_LEN} bytes", path.display()))?;
    Ok(CaSecretSeed::from_bytes(&seed))
}

/// Initializes an offline Owner Root CA seed and self-signed `ML-DSA` Root CA X.509 DER certificate.
pub fn init(args: &QuicCaInitArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mut raw_seed = Zeroizing::new([0_u8; SECRET_LEN]);
    getrandom::fill(raw_seed.as_mut_slice()).context("drawing OS randomness for Owner CA seed")?;
    let signer = OwnerCaSigner::new(CaSecretSeed::from_bytes(&raw_seed), args.sig);
    let ca_cert = signer
        .root_ca_cert_der()
        .context("generating Owner Root CA certificate")?;

    write_secret_file(&args.ca_seed, raw_seed.as_slice())?;
    write_public_file(&args.ca_cert, ca_cert.as_ref())?;
    writeln!(
        out,
        "owner-ca initialized ({}): seed {}, root cert {} ({} bytes)",
        args.sig,
        args.ca_seed.display(),
        args.ca_cert.display(),
        ca_cert.as_ref().len()
    )?;
    Ok(())
}

/// Exports a node's deterministic `ML-DSA` `SubjectPublicKeyInfo` DER and prints its `WgPublicKey`
/// without revealing any private key material.
pub fn export_spki(args: &QuicCaExportArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let dir = StateDir::new(&args.state_dir);
    dir.ensure()
        .with_context(|| format!("ensuring state directory {}", args.state_dir.display()))?;
    let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system())
        .with_context(|| format!("loading node keys in {}", args.state_dir.display()))?;
    let spki = derive_participant_spki(&keys.mesh, args.sig).context("deriving participant SPKI")?;
    write_public_file(&args.out, &spki)?;
    writeln!(
        out,
        "exported {} SPKI ({} bytes) for peer {} to {}",
        args.sig,
        spki.len(),
        keys.mesh.public_key(),
        args.out.display()
    )?;
    Ok(())
}

/// Signs a participant X.509 v3 DER certificate with the offline Owner Root CA.
pub fn issue(args: &QuicCaIssueArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let seed = read_ca_seed(&args.ca_seed)?;
    let (peer_key, spki_der): (WgPublicKey, Vec<u8>) = match (&args.state_dir, &args.spki, args.peer_key) {
        (Some(state_dir), None, None) => {
            let dir = StateDir::new(state_dir);
            dir.ensure()
                .with_context(|| format!("ensuring state directory {}", state_dir.display()))?;
            let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system())
                .with_context(|| format!("loading node keys in {}", state_dir.display()))?;
            let spki = derive_participant_spki(&keys.mesh, args.sig).context("deriving participant SPKI")?;
            (keys.mesh.public_key(), spki)
        }
        (None, Some(spki_path), Some(peer_key)) => {
            let spki = fs::read(spki_path)
                .with_context(|| format!("reading participant SPKI {}", spki_path.display()))?;
            (peer_key, spki)
        }
        _ => {
            bail!("provide either `--state-dir <DIR>` or both `--spki <PATH>` and `--peer-key <PUB>`");
        }
    };

    let signer = OwnerCaSigner::new(seed, args.sig);
    let leaf = signer
        .issue_participant_cert(peer_key, &spki_der)
        .context("signing participant certificate")?;
    write_public_file(&args.out, leaf.as_ref())?;
    writeln!(
        out,
        "issued {} participant cert ({} bytes) for {} to {}",
        args.sig,
        leaf.as_ref().len(),
        peer_key,
        args.out.display()
    )?;
    Ok(())
}
