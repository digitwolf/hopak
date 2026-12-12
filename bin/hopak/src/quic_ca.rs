//! Offline Multi-Root and Intermediate Issuing CA tooling (`hopak admin quic-ca`) for
//! `CertMode::OwnerCa` post-quantum QUIC participant certificates (`ML-DSA-87` / `ML-DSA-65`).
//!
//! Supports both legacy 32-byte `CaSecretSeed` files and Argon2id `hpkseal`-sealed PKCS#8 CA keys,
//! 3-tier `Root -> Intermediate -> Leaf` chains, critical RFC 5280 `NameConstraints` for Delegated
//! Mesh Sub-CAs (`Option C`), and private-key-free PKCS#10 CSR issuance.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use hopak_pki::{
    CERT_ROTATION_SECS, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS, IpSubtree,
    IssuingCa, LeafClaims, LeafUsage, NameConstraintsSpec, OFFICIAL_ROOT_CAS, PkiKeyPair, PkiSigAlg,
    RevokedSerialEntry, RootCa, SubjectAltName, VerifiedCsr, cert_sha256_hex, decode_pem_cert_chain_or_der,
    decode_pem_or_der, encode_pem, extract_basic_constraints, extract_cert_serial as pki_extract_serial,
    extract_cert_validity, peer_mesh_dns_name,
};
use hopak_proto::{AttestationLevel, MeshId, RevocationReason, SecurityPosture, WgPublicKey};
use hopak_quinn::certs::PEER_SAN_DNS;
use hopak_quinn::{
    CaSecretSeed, OwnerCaSigner, PqSig, RevokedCertEntry, SECRET_LEN, build_participant_csr,
    derive_participant_spki_from_seed,
};
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN, SealPurpose, SealV2Context};
use hopak_trust::{Passphrase, SealParams};
use hopakd::text::parse_hex;
use hopakd::{NodeKeys, Random, StateDir, load_or_create_quic_seed};
use serde_json::json;
use zeroize::Zeroizing;

use crate::args::{
    DAY, QuicCaBootstrapArgs, QuicCaCrlArgs, QuicCaCsrArgs, QuicCaExportArgs, QuicCaInitArgs,
    QuicCaInitIntermediateArgs, QuicCaIssueArgs, QuicCaRootsArgs,
};
use crate::secret_file::write_atomic_0600;

/// Prefix of a legacy `hpkseal` v1 Argon2id-sealed CA private key file.
const SEAL_V1_MAGIC: &[u8] = b"hpkseal\x01";
/// Prefix of a domain-separated `hpkseal` v2 (`SealPurpose::QuicOwnerCa`) CA private key file.
const SEAL_V2_MAGIC: &[u8] = b"hpkseal\x02";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pki_alg_of(sig: PqSig) -> PkiSigAlg {
    match sig {
        PqSig::MlDsa87 => PkiSigAlg::MlDsa87,
        PqSig::MlDsa65 => PkiSigAlg::MlDsa65,
    }
}

fn write_public_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn read_passphrase(path: &Path) -> anyhow::Result<Passphrase> {
    let mut raw = Zeroizing::new(
        fs::read(path).with_context(|| format!("reading passphrase file {}", path.display()))?,
    );
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    if raw.is_empty() {
        bail!("passphrase file {} is empty", path.display());
    }
    Ok(Passphrase::from_bytes(raw.to_vec()))
}

fn parse_mesh_id_hex(text: &str) -> anyhow::Result<MeshId> {
    let raw = parse_hex(text.trim()).with_context(|| format!("invalid mesh-id hex {text:?}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_err| anyhow::anyhow!("mesh-id must be exactly 32 bytes (64 hex chars)"))?;
    Ok(MeshId::from_bytes(arr))
}

fn parse_ip_subtree(cidr: &str) -> anyhow::Result<IpSubtree> {
    let (addr_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("subnet {cidr:?} must be CIDR `<ip>/<prefix>`"))?;
    let ip: IpAddr = addr_str
        .parse()
        .with_context(|| format!("invalid IP address in subnet {cidr:?}"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid prefix length in subnet {cidr:?}"))?;
    match ip {
        IpAddr::V4(network) if prefix_len <= 32 => Ok(IpSubtree::V4 {
            network: Ipv4Addr::from(u32::from(network)),
            prefix_len,
        }),
        IpAddr::V6(network) if prefix_len <= 128 => Ok(IpSubtree::V6 {
            network: Ipv6Addr::from(u128::from(network)),
            prefix_len,
        }),
        _ => bail!("CIDR prefix length out of range in {cidr:?}"),
    }
}

fn load_pki_key(key_path: &Path, passphrase_file: Option<&Path>, sig: PqSig) -> anyhow::Result<PkiKeyPair> {
    let raw =
        Zeroizing::new(fs::read(key_path).with_context(|| format!("reading CA key {}", key_path.display()))?);
    if raw.starts_with(SEAL_V2_MAGIC) {
        let pass_path = passphrase_file.ok_or_else(|| {
            anyhow::anyhow!(
                "CA key {} is hpkseal-v2 sealed; supply `--passphrase-file <PATH>`",
                key_path.display()
            )
        })?;
        let pass = read_passphrase(pass_path)?;
        let opened = seal::open_v2(
            &pass,
            SealV2Context::software(SealPurpose::QuicOwnerCa, None),
            &raw,
        )
        .with_context(|| format!("decrypting hpkseal-v2 CA key {}", key_path.display()))?;
        return PkiKeyPair::from_pkcs8(opened.expose_bytes())
            .with_context(|| format!("decoding decrypted PKCS#8 CA key {}", key_path.display()));
    }
    if raw.starts_with(SEAL_V1_MAGIC) {
        let pass_path = passphrase_file.ok_or_else(|| {
            anyhow::anyhow!(
                "CA key {} is Argon2id-sealed; supply `--passphrase-file <PATH>`",
                key_path.display()
            )
        })?;
        let pass = read_passphrase(pass_path)?;
        return PkiKeyPair::open_sealed(&pass, &raw)
            .with_context(|| format!("decrypting sealed CA key {}", key_path.display()));
    }
    if let Ok(seed) = <[u8; SECRET_LEN]>::try_from(raw.as_slice()) {
        return PkiKeyPair::from_mldsa_seed(pki_alg_of(sig), &seed)
            .context("deriving ML-DSA CA keypair from 32-byte seed");
    }
    let pkcs8 = decode_pem_or_der(&raw, "PRIVATE KEY")
        .with_context(|| format!("decoding PKCS#8 CA key {}", key_path.display()))?;
    PkiKeyPair::from_pkcs8(&pkcs8).context("loading PKCS#8 CA key")
}

fn save_ca_key(
    out_path: &Path,
    key_pair: &PkiKeyPair,
    passphrase_file: Option<&Path>,
) -> anyhow::Result<&'static str> {
    if let Some(pass_path) = passphrase_file {
        let pass = read_passphrase(pass_path)?;
        let pkcs8 = key_pair
            .to_pkcs8_der()
            .context("encoding CA PKCS#8 private key before sealing")?;
        let mut salt = [0_u8; SALT_LEN];
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut salt).context("drawing OS salt for CA key seal")?;
        getrandom::fill(&mut nonce).context("drawing OS nonce for CA key seal")?;
        let sealed = seal::seal_v2(
            &pass,
            SealV2Context::software(SealPurpose::QuicOwnerCa, None),
            pkcs8.secret_pkcs8_der(),
            SealParams::RFC9106_SECOND,
            salt,
            nonce,
        )
        .context("sealing CA private key with hpkseal v2 (QuicOwnerCa)")?;
        write_atomic_0600(out_path, &sealed)?;
        Ok("hpkseal-v2-sealed")
    } else {
        let pkcs8 = key_pair
            .to_pkcs8_der()
            .context("encoding CA PKCS#8 private key")?;
        write_atomic_0600(out_path, pkcs8.secret_pkcs8_der())?;
        Ok("PKCS#8-0600")
    }
}

/// Initializes an offline Tier-0 [`RootCa`] (`cA=true, pathLen=1`, 25-year `GeneralizedTime`,
/// optionally Argon2id `hpkseal`-v2 sealed) (`init`).
///
/// The resulting Root CA can only sign Tier-1 [`IssuingCa`] certificates (`init-intermediate`) and
/// Root CRLs (`crl`); direct `Root -> Leaf` issuance is forbidden in 3-tier mode.
pub fn init(args: &QuicCaInitArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let key_pair = PkiKeyPair::generate(pki_alg_of(args.sig)).context("generating Root CA keypair")?;
    let protection = save_ca_key(&args.ca_seed, &key_pair, args.passphrase_file.as_deref())?;
    let cn = args.cn.as_deref().unwrap_or("Hopak Mesh Root CA");
    let root = RootCa::new_root(
        key_pair,
        cn,
        now_unix().saturating_sub(60),
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .context("signing Tier-0 Root CA certificate")?;
    if args.pem {
        write_public_file(&args.ca_cert, root.cert_pem().as_bytes())?;
    } else {
        write_public_file(&args.ca_cert, root.cert_der())?;
    }
    writeln!(
        out,
        "root-ca initialized ({}, {protection}): key {}, cert {} (sha256 {})",
        args.sig,
        args.ca_seed.display(),
        args.ca_cert.display(),
        cert_sha256_hex(root.cert_der())
    )?;
    Ok(())
}

/// Mints a Tier-1 [`IssuingCa`] (`cA=true, pathLen=0`, optional critical `NameConstraints`) signed
/// strictly by a Tier-0 [`RootCa`].
pub fn init_intermediate(args: &QuicCaInitIntermediateArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let root_key = load_pki_key(&args.root_key, args.root_passphrase_file.as_deref(), args.sig)?;
    let root_cert_raw = fs::read(&args.root_cert)
        .with_context(|| format!("reading Root CA cert {}", args.root_cert.display()))?;
    let root_signer = RootCa::from_key_and_cert(root_key, &root_cert_raw)
        .context("loading offline Tier-0 Root CA signer")?;

    let constraints = if let Some(mesh_hex) = &args.mesh_id {
        let mesh_id = parse_mesh_id_hex(mesh_hex)?;
        let mut cidrs = Vec::with_capacity(args.subnets.len());
        for cidr in &args.subnets {
            cidrs.push(parse_ip_subtree(cidr)?);
        }
        Some(NameConstraintsSpec::for_mesh(mesh_id, cidrs))
    } else {
        if !args.subnets.is_empty() {
            bail!("`--subnet` requires `--mesh-id <HEX64>`");
        }
        None
    };

    let ica_key = PkiKeyPair::generate(pki_alg_of(args.sig)).context("generating Intermediate CA keypair")?;
    let protection = save_ca_key(&args.out_key, &ica_key, args.passphrase_file.as_deref())?;
    let ica = root_signer
        .issue_issuing_ca(
            ica_key,
            &args.cn,
            constraints.as_ref(),
            now_unix().saturating_sub(60),
            args.lifetime_days.saturating_mul(DAY),
        )
        .context("signing Tier-1 Intermediate Issuing CA certificate")?;

    if args.pem {
        write_public_file(&args.out_cert, ica.cert_pem().as_bytes())?;
    } else {
        write_public_file(&args.out_cert, ica.cert_der())?;
    }
    writeln!(
        out,
        "intermediate-ca issued ({}, {protection}, constrained={}): key {}, cert {}",
        args.sig,
        constraints.is_some(),
        args.out_key.display(),
        args.out_cert.display()
    )?;
    Ok(())
}

/// Generates a signed PKCS#10 CSR on the node without exposing private keys (`csr`).
pub fn csr(args: &QuicCaCsrArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let dir = StateDir::new(&args.state_dir);
    dir.ensure()
        .with_context(|| format!("ensuring state directory {}", args.state_dir.display()))?;
    let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system())
        .with_context(|| format!("loading node keys in {}", args.state_dir.display()))?;
    let (quic_seed, _) = load_or_create_quic_seed(&dir, &Random::system())
        .with_context(|| format!("loading QUIC identity seed in {}", args.state_dir.display()))?;
    let mesh_id = args.mesh_id.as_deref().map(parse_mesh_id_hex).transpose()?;
    let signed = build_participant_csr(&quic_seed, keys.mesh.public_key(), args.sig, mesh_id)
        .context("signing participant PKCS#10 CSR")?;
    if args.der {
        write_public_file(&args.out, &signed.csr_der)?;
    } else {
        write_public_file(&args.out, signed.csr_pem.as_bytes())?;
    }
    writeln!(
        out,
        "generated {} PKCS#10 CSR for peer {} to {}",
        args.sig,
        keys.mesh.public_key(),
        args.out.display()
    )?;
    Ok(())
}

/// Exports a node's deterministic `ML-DSA` `SubjectPublicKeyInfo` DER (`export-spki`).
pub fn export_spki(args: &QuicCaExportArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let dir = StateDir::new(&args.state_dir);
    dir.ensure()
        .with_context(|| format!("ensuring state directory {}", args.state_dir.display()))?;
    let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system())
        .with_context(|| format!("loading node keys in {}", args.state_dir.display()))?;
    let (quic_seed, _) = load_or_create_quic_seed(&dir, &Random::system())
        .with_context(|| format!("loading QUIC identity seed in {}", args.state_dir.display()))?;
    let spki = derive_participant_spki_from_seed(&quic_seed, keys.mesh.public_key(), args.sig)
        .context("deriving participant SPKI")?;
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

fn extract_peer_from_csr(verified: &VerifiedCsr) -> anyhow::Result<WgPublicKey> {
    for san in verified.requested_sans() {
        if let SubjectAltName::Uri(uri) = san
            && let Some(hex_key) = uri.strip_prefix("urn:hopak:peer:")
        {
            let raw = parse_hex(hex_key).context("invalid hex in CSR urn:hopak:peer URI")?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_err| anyhow::anyhow!("CSR peer key URI must be 32 bytes"))?;
            return Ok(WgPublicKey::from_bytes(arr));
        }
    }
    bail!("CSR lacks `urn:hopak:peer:<HEX64>` SubjectAltName URI")
}

fn resolve_peer_and_spki(
    csr: Option<&Path>,
    state_dir: Option<&Path>,
    spki: Option<&Path>,
    peer_key: Option<WgPublicKey>,
    sig: PqSig,
) -> anyhow::Result<(WgPublicKey, Vec<u8>)> {
    if let Some(csr_path) = csr {
        if state_dir.is_some() || spki.is_some() {
            bail!("`--csr` cannot be combined with `--state-dir` or `--spki`");
        }
        let raw_csr = fs::read(csr_path).with_context(|| format!("reading CSR {}", csr_path.display()))?;
        let verified = VerifiedCsr::parse_and_verify(&raw_csr)
            .with_context(|| format!("verifying PKCS#10 CSR Proof-of-Possession {}", csr_path.display()))?;
        let csr_peer = extract_peer_from_csr(&verified)?;
        if let Some(expected) = peer_key
            && expected != csr_peer
        {
            bail!("CSR peer key {csr_peer} does not match `--peer-key {expected}`");
        }
        return Ok((csr_peer, verified.spki_der().to_vec()));
    }
    match (state_dir, spki, peer_key) {
        (Some(state_dir), None, expected_peer) => {
            let dir = StateDir::new(state_dir);
            dir.ensure()
                .with_context(|| format!("ensuring state directory {}", state_dir.display()))?;
            let (keys, _) = NodeKeys::load_or_create(&dir, &Random::system())
                .with_context(|| format!("loading node keys in {}", state_dir.display()))?;
            let actual_peer = keys.mesh.public_key();
            if let Some(expected) = expected_peer
                && expected != actual_peer
            {
                bail!("state dir peer key {actual_peer} does not match `--peer-key {expected}`");
            }
            let (quic_seed, _) = load_or_create_quic_seed(&dir, &Random::system())
                .with_context(|| format!("loading QUIC identity seed in {}", state_dir.display()))?;
            let spki_der = derive_participant_spki_from_seed(&quic_seed, actual_peer, sig)
                .context("deriving participant SPKI")?;
            Ok((actual_peer, spki_der))
        }
        (None, Some(spki_path), Some(peer_key)) => {
            let spki_der = fs::read(spki_path)
                .with_context(|| format!("reading participant SPKI {}", spki_path.display()))?;
            Ok((peer_key, spki_der))
        }
        _ => bail!(
            "provide `--csr <PATH>`, `--state-dir <DIR>`, or both `--spki <PATH>` and `--peer-key <PUB>`"
        ),
    }
}

fn resolve_subject_peer_and_spki(args: &QuicCaIssueArgs) -> anyhow::Result<(WgPublicKey, Vec<u8>)> {
    resolve_peer_and_spki(
        args.csr.as_deref(),
        args.state_dir.as_deref(),
        args.spki.as_deref(),
        args.peer_key,
        args.sig,
    )
}

fn resolve_optional_bootstrap_subject(
    args: &QuicCaBootstrapArgs,
) -> anyhow::Result<Option<(WgPublicKey, Vec<u8>)>> {
    if args.csr.is_none() && args.state_dir.is_none() && args.spki.is_none() && args.peer_key.is_none() {
        return Ok(None);
    }
    if args.csr.is_none() && args.state_dir.is_none() && args.spki.is_none() {
        bail!(
            "`--peer-key` alone cannot mint a bootable `hopakd` leaf because `hopakd` derives its \
             ML-DSA key from `<state_dir>/quic.key`; pass `--state-dir <DIR>`, `--csr <PATH>`, or \
             `--spki <PATH> --peer-key <B64>`"
        );
    }
    resolve_peer_and_spki(
        args.csr.as_deref(),
        args.state_dir.as_deref(),
        args.spki.as_deref(),
        args.peer_key,
        args.sig,
    )
    .map(Some)
}

fn build_requested_posture(args: &QuicCaIssueArgs) -> anyhow::Result<Option<SecurityPosture>> {
    match (args.rot, args.os.as_ref(), args.epoch) {
        (None, None, None) => Ok(None),
        (Some(rot), Some(os), epoch) => {
            // CLI `--rot` carries no cryptographic hardware attestation chain, so it is always
            // stamped `AttestationLevel::SelfReported` (never `HardwareAttested` without verified
            // hardware evidence).
            Ok(Some(SecurityPosture::new(
                os.clone(),
                rot,
                AttestationLevel::SelfReported,
                epoch.unwrap_or(1),
            )))
        }
        (Some(_), None, _) => {
            bail!("`--rot` requires `--os <FAMILY:VERSION>` (e.g. `linux:6.12.4` or `ios:18.2.0`)")
        }
        (None, Some(_), _) => {
            bail!("`--os` requires `--rot <ROT>` (e.g. `tpm2`, `secure-enclave`, or `software`)")
        }
        (None, None, Some(_)) => {
            bail!("`--epoch` requires both `--rot <ROT>` and `--os <FAMILY:VERSION>`")
        }
    }
}

/// Signs a Tier-2 operational participant X.509 v3 leaf certificate (or `[leaf, issuing_ca]` PEM
/// chain) strictly from a Tier-1 [`IssuingCa`] (`issue`).
///
/// Direct `Root -> Leaf` signing is forbidden in 3-tier mode: passing a Tier-0 Root CA certificate
/// (`pathLen >= 1`) fails closed.
pub fn issue(args: &QuicCaIssueArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let (peer_key, spki_der) = resolve_subject_peer_and_spki(args)?;
    let now = now_unix();
    let lifetime_secs = args.lifetime_days.saturating_mul(DAY);
    let mesh_id = args.mesh_id.as_deref().map(parse_mesh_id_hex).transpose()?;
    let requested_posture = build_requested_posture(args)?;

    if let Some(ca_cert_path) = &args.ca_cert {
        let ca_key = load_pki_key(&args.ca_seed, args.passphrase_file.as_deref(), args.sig)?;
        let ca_cert_raw = fs::read(ca_cert_path)
            .with_context(|| format!("reading Tier-1 Issuing CA cert {}", ca_cert_path.display()))?;
        let signer = IssuingCa::from_key_and_cert(ca_key, &ca_cert_raw).context(
            "loading Tier-1 Issuing CA signer (only pathLen=0 Issuing CAs may sign leaves; \
             Root CAs are forbidden)",
        )?;
        let dns = match mesh_id {
            Some(mid) => peer_mesh_dns_name(peer_key, mid),
            None => PEER_SAN_DNS.to_owned(),
        };
        let mut claims = LeafClaims::new().with_peer_key(peer_key);
        if let Some(mid) = mesh_id {
            claims = claims.with_mesh_id(mid);
        }
        for &role in &args.roles {
            claims = claims.with_role(role);
        }
        for tag in &args.tags {
            claims = claims.with_tag(tag);
        }
        if let Some(posture) = requested_posture {
            claims = claims.with_posture(posture);
        }

        let transport_sans = [SubjectAltName::Dns(dns)];
        let cn = format!("hopak-peer-{peer_key}");
        let short_cn = cn.get(..cn.len().min(32)).unwrap_or("hopak-peer");
        let leaf_der = signer
            .issue_operational_leaf(
                &spki_der,
                short_cn,
                &transport_sans,
                &claims,
                LeafUsage::MutualPeerAuth,
                now.saturating_sub(60),
                lifetime_secs,
            )
            .context("signing 3-tier Tier-2 operational leaf certificate")?;
        if args.pem_chain {
            let mut bundle = encode_pem("CERTIFICATE", &leaf_der);
            bundle.push_str(&signer.cert_pem());
            write_public_file(&args.out, bundle.as_bytes())?;
        } else {
            write_public_file(&args.out, &leaf_der)?;
        }
        writeln!(
            out,
            "issued {} participant cert ({} bytes, chain={}, valid {} days) for {} to {}",
            args.sig,
            leaf_der.len(),
            args.pem_chain,
            args.lifetime_days,
            peer_key,
            args.out.display()
        )?;
        return Ok(());
    }

    if !args.roles.is_empty() || !args.tags.is_empty() || requested_posture.is_some() {
        bail!(
            "SPV and AuthZ claim flags (`--role`, `--tag`, `--rot`, `--os`, `--epoch`) require 3-tier \
             Tier-1 Issuing CA mode (`--ca-cert <PATH>`)"
        );
    }

    let raw = Zeroizing::new(
        fs::read(&args.ca_seed).with_context(|| format!("reading CA seed {}", args.ca_seed.display()))?,
    );
    let seed_arr: [u8; SECRET_LEN] = raw.as_slice().try_into().map_err(|_err| {
        anyhow::anyhow!(
            "3-tier / sealed CA key {} requires a Tier-1 Issuing CA certificate via `--ca-cert <PATH>`",
            args.ca_seed.display()
        )
    })?;
    let signer = OwnerCaSigner::new(CaSecretSeed::from_bytes(&seed_arr), args.sig);
    let leaf = signer
        .issue_participant_cert_at(peer_key, &spki_der, now, lifetime_secs)
        .context("signing participant certificate")?;
    write_public_file(&args.out, leaf.as_ref())?;
    writeln!(
        out,
        "issued {} participant cert ({} bytes, valid {} days) for {} to {}",
        args.sig,
        leaf.as_ref().len(),
        args.lifetime_days,
        peer_key,
        args.out.display()
    )?;
    Ok(())
}

fn collect_crl_serials(args: &QuicCaCrlArgs) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut serials = Vec::with_capacity(args.revoke_certs.len() + args.revoke_serials.len());
    for cert_path in &args.revoke_certs {
        let raw =
            fs::read(cert_path).with_context(|| format!("reading certificate {}", cert_path.display()))?;
        let chain = decode_pem_cert_chain_or_der(&raw)
            .with_context(|| format!("decoding certificate {}", cert_path.display()))?;
        let Some(leaf_der) = chain.first() else {
            bail!(
                "certificate file {} contains no certificates",
                cert_path.display()
            );
        };
        let serial = pki_extract_serial(leaf_der)
            .with_context(|| format!("extracting serial from {}", cert_path.display()))?;
        serials.push(serial);
    }
    for hex_serial in &args.revoke_serials {
        let serial = parse_hex(hex_serial).with_context(|| format!("invalid hex serial {hex_serial:?}"))?;
        serials.push(serial);
    }
    Ok(serials)
}

/// Signs an RFC 5280 X.509 v2 CRL (`crl`).
pub fn crl(args: &QuicCaCrlArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let now = now_unix();
    let reason = match &args.reason {
        Some(text) => {
            let parsed = RevocationReason::from_str(text)
                .map_err(|_err| anyhow::anyhow!("unknown revocation reason {text:?}"))?;
            Some(u8::try_from(u32::from(parsed)).unwrap_or(0))
        }
        None => None,
    };

    let serials = collect_crl_serials(args)?;
    let revoked_count = serials.len();
    let next_update = now.saturating_add(args.validity_days.saturating_mul(DAY));
    if let Some(ca_cert_path) = &args.ca_cert {
        let ca_key = load_pki_key(&args.ca_seed, args.passphrase_file.as_deref(), args.sig)?;
        let ca_cert_raw =
            fs::read(ca_cert_path).with_context(|| format!("reading CA cert {}", ca_cert_path.display()))?;
        let cert_der = decode_pem_or_der(&ca_cert_raw, "CERTIFICATE")
            .with_context(|| format!("decoding CA cert {}", ca_cert_path.display()))?;
        let (is_ca, path_len) = extract_basic_constraints(&cert_der)
            .with_context(|| format!("inspecting BasicConstraints of {}", ca_cert_path.display()))?;
        if !is_ca {
            bail!(
                "certificate {} is not a CA (cA=false) and cannot sign a CRL",
                ca_cert_path.display()
            );
        }
        let pki_entries: Vec<RevokedSerialEntry> = serials
            .into_iter()
            .map(|serial| RevokedSerialEntry {
                serial,
                revoked_at: now,
                reason,
            })
            .collect();
        let issued = if path_len == Some(0) {
            let signer = IssuingCa::from_key_and_cert(ca_key, &cert_der)
                .context("loading Tier-1 Issuing CA signer for CRL")?;
            signer
                .issue_crl(args.crl_number, now, next_update, &pki_entries)
                .context("signing Tier-1 Issuing CA X.509 v2 CRL")?
        } else {
            let signer = RootCa::from_key_and_cert(ca_key, &cert_der)
                .context("loading Tier-0 Root CA signer for CRL")?;
            signer
                .issue_crl(args.crl_number, now, next_update, &pki_entries)
                .context("signing Tier-0 Root CA X.509 v2 CRL")?
        };
        if args.pem {
            write_public_file(&args.out, issued.crl_pem.as_bytes())?;
        } else {
            write_public_file(&args.out, &issued.crl_der)?;
        }
    } else {
        let raw = Zeroizing::new(
            fs::read(&args.ca_seed).with_context(|| format!("reading CA seed {}", args.ca_seed.display()))?,
        );
        let seed_arr: [u8; SECRET_LEN] = raw.as_slice().try_into().map_err(|_err| {
            anyhow::anyhow!(
                "sealed/intermediate CA key {} requires `--ca-cert <PATH>`",
                args.ca_seed.display()
            )
        })?;
        let signer = OwnerCaSigner::new(CaSecretSeed::from_bytes(&seed_arr), args.sig);
        let entries: Vec<RevokedCertEntry> = serials
            .into_iter()
            .map(|serial| RevokedCertEntry {
                serial,
                revoked_at: now,
                reason,
            })
            .collect();
        let issued = signer
            .issue_crl(args.crl_number, now, next_update, &entries)
            .context("signing Owner-CA X.509 v2 CRL")?;
        if args.pem {
            write_public_file(&args.out, issued.crl_pem.as_bytes())?;
        } else {
            write_public_file(&args.out, &issued.crl_der)?;
        }
    }

    writeln!(
        out,
        "issued {} X.509 v2 CRL #{} ({revoked_count} revoked entries, valid {} days, {}) to {}",
        args.sig,
        args.crl_number,
        args.validity_days,
        if args.pem { "PEM" } else { "DER" },
        args.out.display()
    )?;
    Ok(())
}

/// Displays or exports Hopak's compiled-in official Root CA trust anchors (`roots`).
pub fn roots(args: &QuicCaRootsArgs, out: &mut impl Write) -> anyhow::Result<()> {
    if let Some(dir) = &args.export_dir {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        for root in OFFICIAL_ROOT_CAS {
            let pem = encode_pem("CERTIFICATE", root.cert_der);
            let dst = dir.join(format!("{}.pem", root.id));
            write_public_file(&dst, pem.as_bytes())?;
        }
    }
    if args.json {
        let items: Vec<_> = OFFICIAL_ROOT_CAS
            .iter()
            .map(|r| {
                let (nb, na) = extract_cert_validity(r.cert_der).unwrap_or((0, 0));
                json!({
                    "id": r.id,
                    "common_name": r.common_name,
                    "alg": r.alg.as_str(),
                    "sha256": cert_sha256_hex(r.cert_der),
                    "not_before": nb,
                    "not_after": na,
                })
            })
            .collect();
        writeln!(out, "{}", serde_json::to_string_pretty(&items)?)?;
    } else {
        for r in OFFICIAL_ROOT_CAS {
            let (_nb, na) = extract_cert_validity(r.cert_der).unwrap_or((0, 0));
            writeln!(
                out,
                "{}  {}  {}  sha256={}  not_after={na}",
                r.id,
                r.alg,
                r.common_name,
                cert_sha256_hex(r.cert_der)
            )?;
        }
    }
    Ok(())
}

/// Guided one-command 3-tier PKI bootstrap (`bootstrap`, `DESIGN.md` section 10.4, row 177):
/// creates a Tier-0 [`RootCa`], a mesh-constrained Tier-1 [`IssuingCa`], an initial empty Tier-1
/// RFC 5280 CRL, and optionally a first Tier-2 operational leaf + `[leaf, issuing_ca]` PEM chain.
pub fn bootstrap(args: &QuicCaBootstrapArgs, out: &mut impl Write) -> anyhow::Result<()> {
    let mesh_id = parse_mesh_id_hex(&args.mesh_id)?;
    let mut cidrs = Vec::with_capacity(args.subnets.len());
    for cidr in &args.subnets {
        cidrs.push(parse_ip_subtree(cidr)?);
    }
    let subject = resolve_optional_bootstrap_subject(args)?;
    let constraints = NameConstraintsSpec::for_mesh(mesh_id, cidrs);
    fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating bootstrap directory {}", args.out_dir.display()))?;

    let now = now_unix();
    let alg = pki_alg_of(args.sig);

    let root_key = PkiKeyPair::generate(alg).context("generating Tier-0 Root CA keypair")?;
    let root_key_path = args.out_dir.join("root-ca.key");
    let root_cert_path = args.out_dir.join("root-ca.crt");
    let root_prot = save_ca_key(&root_key_path, &root_key, args.passphrase_file.as_deref())?;
    let root = RootCa::new_root(
        root_key,
        "Hopak Mesh Root CA",
        now.saturating_sub(60),
        DEFAULT_ROOT_CA_LIFETIME_SECS,
    )
    .context("signing Tier-0 Root CA certificate")?;
    write_public_file(&root_cert_path, root.cert_pem().as_bytes())?;

    let ica_key = PkiKeyPair::generate(alg).context("generating Tier-1 Issuing CA keypair")?;
    let ica_key_path = args.out_dir.join("issuing-ca.key");
    let ica_cert_path = args.out_dir.join("issuing-ca.crt");
    let ica_prot = save_ca_key(&ica_key_path, &ica_key, args.passphrase_file.as_deref())?;
    let ica = root
        .issue_issuing_ca(
            ica_key,
            "Hopak Mesh Issuing CA",
            Some(&constraints),
            now.saturating_sub(60),
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
        )
        .context("signing Tier-1 Issuing CA certificate")?;
    write_public_file(&ica_cert_path, ica.cert_pem().as_bytes())?;

    let crl_path = args.out_dir.join("issuing-ca.crl");
    let crl = ica
        .issue_crl(1, now, now.saturating_add(30 * DAY), &[])
        .context("signing initial Tier-1 Issuing CA CRL")?;
    write_public_file(&crl_path, crl.crl_pem.as_bytes())?;

    let chain_path = match subject {
        Some((peer_key, spki_der)) => Some(bootstrap_first_leaf(
            args, &ica, mesh_id, peer_key, &spki_der, now,
        )?),
        None => None,
    };
    print_bootstrap_summary(
        args,
        (root_prot, &root_key_path, &root_cert_path, root.cert_der()),
        (ica_prot, &ica_key_path, &ica_cert_path, &crl_path),
        chain_path.as_deref(),
        out,
    )
}

fn print_bootstrap_summary(
    args: &QuicCaBootstrapArgs,
    root_info: (&str, &Path, &Path, &[u8]),
    ica_info: (&str, &Path, &Path, &Path),
    chain_path: Option<&Path>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let (root_prot, root_key_path, root_cert_path, root_der) = root_info;
    let (ica_prot, ica_key_path, ica_cert_path, crl_path) = ica_info;
    writeln!(
        out,
        "3-tier PKI bootstrapped in {} ({}):",
        args.out_dir.display(),
        args.sig
    )?;
    writeln!(
        out,
        "  Tier-0 Root CA:    {} ({root_prot}, move offline) / {} (sha256 {})",
        root_key_path.display(),
        root_cert_path.display(),
        cert_sha256_hex(root_der)
    )?;
    writeln!(
        out,
        "  Tier-1 Issuing CA: {} ({ica_prot}) / {} (NameConstraints locked to mesh)",
        ica_key_path.display(),
        ica_cert_path.display()
    )?;
    writeln!(
        out,
        "  Tier-1 CRL #1:     {} (0 revoked, valid 30d)",
        crl_path.display()
    )?;
    if let Some(chain) = chain_path {
        writeln!(
            out,
            "  Tier-2 Leaf Chain: {} (signed for node SPKI; private key stays in <state_dir>/quic.key)",
            chain.display()
        )?;
    }
    writeln!(out, "\nNext steps:")?;
    writeln!(
        out,
        "  1. Move {} to offline cold storage.",
        root_key_path.display()
    )?;
    if let Some(chain) = chain_path {
        writeln!(
            out,
            "  2. Enable 3-tier Owner-CA in /var/lib/hopak/settings:\n     \
             cert_mode = owner-ca\n     owner_ca_cert = {}\n     participant_cert = {}",
            root_cert_path.display(),
            chain.display()
        )?;
    } else {
        writeln!(
            out,
            "  2. Issue node leaves from the Tier-1 Issuing CA:\n     \
             hopak admin quic-ca issue --ca-seed {} --ca-cert {} --csr <node.csr> \
             --mesh-id {} --pem-chain --out <chain.pem>",
            ica_key_path.display(),
            ica_cert_path.display(),
            args.mesh_id
        )?;
    }
    Ok(())
}

fn bootstrap_first_leaf(
    args: &QuicCaBootstrapArgs,
    ica: &IssuingCa,
    mesh_id: MeshId,
    peer_key: WgPublicKey,
    spki_der: &[u8],
    now: u64,
) -> anyhow::Result<std::path::PathBuf> {
    let mut claims = LeafClaims::new().with_mesh_id(mesh_id).with_peer_key(peer_key);
    for &role in &args.roles {
        claims = claims.with_role(role);
    }
    let dns = peer_mesh_dns_name(peer_key, mesh_id);
    let cn = match &args.node_name {
        Some(name) if !name.trim().is_empty() => format!("hopak-{}", name.trim()),
        _ => format!("hopak-peer-{peer_key}"),
    };
    let short_cn = cn.get(..cn.len().min(32)).unwrap_or("hopak-peer");
    let leaf_der = ica
        .issue_operational_leaf(
            spki_der,
            short_cn,
            &[SubjectAltName::Dns(dns)],
            &claims,
            LeafUsage::MutualPeerAuth,
            now.saturating_sub(60),
            CERT_ROTATION_SECS,
        )
        .context("signing bootstrapped Tier-2 operational leaf certificate")?;

    let leaf_pem = encode_pem("CERTIFICATE", &leaf_der);
    write_public_file(&args.out_dir.join("leaf.crt"), leaf_pem.as_bytes())?;
    let mut bundle = leaf_pem;
    bundle.push_str(&ica.cert_pem());
    let chain_path = args.out_dir.join("chain.pem");
    write_public_file(&chain_path, bundle.as_bytes())?;
    Ok(chain_path)
}
